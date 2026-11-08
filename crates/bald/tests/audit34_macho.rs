#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 34): inputs built with clang/llvm-mc,
//! linked by bald as ld64.lld and compared with the pinned ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};

/// A stand-in SDK whose libSystem stub exports `_puts`, plus `libw`, a
/// dylib exporting the weak definition `_wdef` and the strong `_strong`.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _puts, dyld_stub_binder, __tlv_bootstrap ]\n...\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lib.join("libw.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libw.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _strong ]\n\
             \x20   weak-symbols: [ _wdef ]\n...\n"
        ),
    )
    .unwrap();
    root
}

fn link(program: &Path, arch: &str, root: &Path, out: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
        .arg(root)
        .arg("-lSystem")
        .arg("-o")
        .arg(out)
        .args(args)
        .output()
        .unwrap()
}

/// The `dyld information` rows (`--dyld-info`) of a chained-fixups image
/// that bind `name`, as `(dylib column, symbol)`.
fn chained_binds(image: &Path, name: &str) -> Vec<String> {
    objdump(&["--macho", "--dyld-info"], image)
        .lines()
        .filter(|line| line.contains(" bind ") && line.split_whitespace().last() == Some(name))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// Severity: wrong-output (runtime symbol resolution). Input:
/// compiler-generated.
///
/// ld64.lld 23 gives every chained-fixups import that needs weak
/// coalescing the weak-lookup ordinal (`BIND_SPECIAL_DYLIB_WEAK_LOOKUP`,
/// -3), whatever the namespace: `ordinalForSymbol` checks `needsWeakBind`
/// before `ordinalForDylibSymbol` picks the flat ordinal. That import is
/// the chained analogue of the classic format's weak-bind opcode, and
/// bald's own classic output of the same link carries both the flat bind
/// and a weak bind for it. With `-flat_namespace -fixup_chains`, a call to
/// and a pointer to `_wdef`, a weak definition exported by `libw.dylib`,
/// get the flat-lookup ordinal (-2, `flat-namespace` in
/// `llvm-objdump --dyld-info`) from bald, so dyld binds them to the first
/// image exporting the name instead of coalescing them with the other
/// images' weak definitions (a later strong definition no longer wins).
/// `crates/bald-macho-finish-dyld/src/lib.rs`, `finish` (the chained
/// branch that switches imported weak definitions to weak lookup skips
/// binds whose ordinal is already `BIND_SPECIAL_DYLIB_FLAT_LOOKUP`).
#[test]
fn flat_namespace_chained_weak_definition_import_uses_weak_lookup() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let object = t.compile(
            &["clang", "-target", &format!("{arch}-apple-macos11")],
            &format!("main_{arch}.c"),
            "int wdef(void), strong(void);\nvoid *p = (void *)wdef;\n\
             int main(void) { return wdef() + strong(); }\n",
            &["-O1"],
        );
        let object = object.display().to_string();
        let args = ["-flat_namespace", "-fixup_chains", "-lw", object.as_str()];
        let reference = t.path(&format!("ref_{arch}"));
        assert_success(&link(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &args), "ld64.lld");
        let expected = chained_binds(&reference, "_wdef");
        assert!(
            !expected.is_empty() && expected.iter().all(|row| row.contains(" weak _wdef")),
            "{arch}: reference binds {expected:?}"
        );
        let ours = t.path(&format!("bald_{arch}"));
        assert_success(&link(&bald_executable(), arch, &root, &ours, &args), "bald");
        let got = chained_binds(&ours, "_wdef");
        if got.len() != expected.len() || !got.iter().all(|row| row.contains(" weak _wdef")) {
            failures.push(format!("{arch}: {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "ld64.lld 23 imports a weak definition with the weak-lookup ordinal under -flat_namespace \
         -fixup_chains; bald used flat lookup: {failures:?}"
    );
}

/// Severity: wrong-output (exported symbol). Input: assembler-generated.
///
/// ld64.lld 23 treats an absolute symbol like any other definition under
/// `-dead_strip`: in an executable (no `-export_dynamic`) only the entry
/// point, `-u` names and no-dead-strip symbols are roots, and an absolute
/// `Defined` without a section is live only once something refers to it
/// (`Defined::isLive` reads `used`, set by `markLive`). So an unreferenced
/// global `_abs_sym = 0x1234` is neither in the symbol table nor in the
/// export trie of `-dead_strip` output. bald keeps it in both, on arm64 and
/// x86_64, while dead-stripping an unreferenced function beside it: the
/// export collector (`collect_exports` in
/// `crates/bald-macho-exports/src/lib.rs`) emits every external absolute
/// symbol of a loaded object before any liveness check, and the symbol
/// table keeps it the same way.
#[test]
fn dead_strip_removes_unreferenced_absolute_symbol() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let source = t.path(&format!("abs_{arch}.s"));
        let ret = if arch == "arm64" { "ret" } else { "retq" };
        std::fs::write(
            &source,
            format!(
                "  .section __TEXT,__text,regular,pure_instructions\n  .globl _main\n_main: {ret}\n\
                 \x20 .globl _unused\n_unused: {ret}\n  .globl _abs_sym\n  _abs_sym = 0x1234\n\
                 .subsections_via_symbols\n"
            ),
        )
        .unwrap();
        let object = source.with_extension("o");
        let out = Command::new("llvm-mc")
            .args([&format!("-triple={arch}-apple-macos11"), "-filetype=obj", "-o"])
            .arg(&object)
            .arg(&source)
            .output()
            .unwrap();
        assert_success(&out, "llvm-mc");
        let object = object.display().to_string();
        let args = ["-dead_strip", object.as_str()];
        let names = |image: &Path| {
            let symbols = objdump(&["--macho", "--syms"], image);
            let exports = objdump(&["--macho", "--exports-trie"], image);
            (symbols.contains("_unused"), symbols.contains("_abs_sym"), exports.contains("_abs_sym"))
        };
        let reference = t.path(&format!("ref_abs_{arch}"));
        assert_success(&link(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &args), "ld64.lld");
        assert_eq!(names(&reference), (false, false, false), "{arch}: reference");
        let ours = t.path(&format!("bald_abs_{arch}"));
        assert_success(&link(&bald_executable(), arch, &root, &ours, &args), "bald");
        let got = names(&ours);
        if got != (false, false, false) {
            failures.push(format!("{arch}: (_unused in symtab, _abs_sym in symtab, _abs_sym exported) = {got:?}"));
        }
    }
    assert!(failures.is_empty(), "ld64.lld 23 dead-strips an unreferenced absolute symbol; bald kept it: {failures:?}");
}

/// Severity: internal error on malformed input (robustness). Input:
/// compiler-generated, one relocation byte patched.
///
/// A `__thread_vars` relocation whose 8-byte field lies inside the section
/// but straddles two 24-byte TLV descriptors (here the second descriptor's
/// `__tlv_bootstrap` UNSIGNED moved from offset 0x18 to 0x15) is accepted
/// by ld64.lld 23 and, without `-dead_strip`, by bald. With `-dead_strip`
/// (or `--icf=all`), which split `__thread_vars` into one atom per
/// descriptor, bald fails with `error[internal-invariant]: Mach-O
/// relocation field escaped its validated section bounds`, an
/// internal-consistency failure rather than a diagnostic about the input:
/// the relocation was validated against its section, then written through
/// the 24-byte atom that holds its start (`relocation_field` in
/// `crates/bald-macho-link-util/src/lib.rs`). Found by mutation fuzzing of
/// clang-generated objects.
#[test]
fn straddling_thread_vars_relocation_is_not_an_internal_error() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let object = t.compile(
        &["clang", "-target", "x86_64-apple-macos11"],
        "tlv.c",
        "__thread int a = 1;\n__thread int b = 2;\nint main(void) { return a + b; }\n",
        &["-O1"],
    );
    let mut bytes = std::fs::read(&object).unwrap();
    // Find __thread_vars and its relocation at r_address 0x18.
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let mut offset = 32;
    let mut patched = false;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if cmd == 0x19 {
            let nsects = u32::from_le_bytes(bytes[offset + 64..offset + 68].try_into().unwrap()) as usize;
            for index in 0..nsects {
                let header = offset + 72 + 80 * index;
                if &bytes[header..header + 13] != b"__thread_vars" {
                    continue;
                }
                let reloff = u32::from_le_bytes(bytes[header + 56..header + 60].try_into().unwrap()) as usize;
                let nreloc = u32::from_le_bytes(bytes[header + 60..header + 64].try_into().unwrap()) as usize;
                for r in 0..nreloc {
                    let at = reloff + 8 * r;
                    if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 0x18 {
                        bytes[at..at + 4].copy_from_slice(&0x15u32.to_le_bytes());
                        patched = true;
                        break;
                    }
                }
            }
        }
        offset += size;
    }
    assert!(patched, "the descriptor relocation at 0x18 was not found");
    let mutated = t.path("tlv_mutated.o");
    std::fs::write(&mutated, &bytes).unwrap();
    let mutated = mutated.display().to_string();
    let reference = t.path("ref_tlv");
    let args = ["-dead_strip", mutated.as_str()];
    assert_success(&link(&reference_lld_path(Flavor::Ld64Lld), "x86_64", &root, &reference, &args), "ld64.lld");
    let ours = t.path("bald_tlv");
    let out = link(&bald_executable(), "x86_64", &root, &ours, &args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("internal-invariant"),
        "a straddling __thread_vars relocation is an input error at worst, not an internal invariant failure: {stderr}"
    );
}

/// Assemble `source` for `arch` with llvm-mc.
fn assemble(t: &Md, arch: &str, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("llvm-mc")
        .args([&format!("-triple={arch}-apple-macos11"), "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path)
        .output()
        .unwrap();
    assert_success(&out, "llvm-mc");
    object
}

/// The addresses `llvm-objdump --rebase` lists for a classic-fixups image.
fn classic_rebases(image: &Path) -> Vec<u64> {
    objdump(&["--macho", "--rebase"], image)
        .lines()
        .filter(|line| line.ends_with("pointer"))
        .filter_map(|line| line.split_whitespace().nth(2))
        .map(|address| u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap())
        .collect()
}

/// Severity: wrong-output (runtime data corruption) and a spurious link
/// failure with chained fixups. Input: assembler-generated.
///
/// When two objects define the same weak data symbol, ld64.lld 23 keeps the
/// first definition and drops the other copy with all of its relocations.
/// If the dropped copy also carries a local label at its start (`_d1:`
/// followed by `_w:`), bald keeps that copy placed as an alias of the
/// winner and still turns the copy's UNSIGNED relocations into fixups at
/// the winner's address plus each relocation's offset. Here the kept `_d1`
/// is 8 bytes (`.quad _main`) and the dropped one 16 (`.quad _d5+8`,
/// `.quad _d5`): bald emits a second rebase for `_d1` and a rebase of the
/// next symbol, `_d5`, whose stored value is 0, so at load time dyld adds
/// the slide to `_d5`. With `-fixup_chains` the duplicated `_d1` fixup
/// makes the link fail ("chained fixups at 0x4000 and 0x4000 are not
/// separated by a nonzero 4-byte stride"). arm64 and x86_64 alike.
/// `collect_rebases` in `crates/bald-macho-link-util/src/lib.rs` walks
/// every placed section, and only `__cfstring` is filtered through
/// `owns_fixups`.
#[test]
fn dropped_weak_copy_contributes_no_fixups() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let ret = if arch == "arm64" { "ret" } else { "retq" };
        let first = assemble(
            &t,
            arch,
            &format!("first_{arch}.s"),
            &format!(
                "  .section __TEXT,__text,regular,pure_instructions\n  .globl _main\n_main: {ret}\n\
                 \x20 .section __DATA,__data\n  .p2align 3\n  .globl _d1\n  .weak_definition _d1\n\
                 _d1: .quad _main\n  .globl _d5\n_d5: .quad 0\n.subsections_via_symbols\n"
            ),
        );
        let second = assemble(
            &t,
            arch,
            &format!("second_{arch}.s"),
            "  .section __DATA,__data\n  .p2align 3\n  .globl _d1\n  .weak_definition _d1\n\
             _d1:\n_w: .quad _d5+8\n  .quad _d5\n.subsections_via_symbols\n",
        );
        let (first, second) = (first.display().to_string(), second.display().to_string());
        let reference = t.path(&format!("ref_weak_{arch}"));
        let args = [first.as_str(), second.as_str()];
        assert_success(&link(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &args), "ld64.lld");
        let expected = classic_rebases(&reference);
        assert_eq!(expected.len(), 1, "{arch}: reference rebases only _d1's pointer");
        let ours = t.path(&format!("bald_weak_{arch}"));
        assert_success(&link(&bald_executable(), arch, &root, &ours, &args), "bald");
        let got = classic_rebases(&ours);
        if got.len() != 1 {
            failures.push(format!("{arch}: classic rebases at {got:x?}"));
        }
        let chained = t.path(&format!("bald_weak_chained_{arch}"));
        let args = ["-fixup_chains", first.as_str(), second.as_str()];
        let out = link(&bald_executable(), arch, &root, &chained, &args);
        if !out.status.success() {
            failures.push(format!("{arch} -fixup_chains: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    assert!(
        failures.is_empty(),
        "ld64.lld 23 drops the losing weak copy's relocations; bald turned them into fixups at the \
         winner's address: {failures:?}"
    );
}
