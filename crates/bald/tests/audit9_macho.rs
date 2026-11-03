#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 9): realistic compiler output linked with
//! bald as ld64.lld, checked against the pinned ld64.lld 23 (and Apple's
//! ld64 where LLD has no counterpart).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::section_size;
use bald_test_support_macho::macho::{Md, Sdk, assert_success, have_clangxx};

/// Compile C++ `src` for x86_64 macOS 13 at `-O2`.
fn cxx_x86_64(t: &Md, name: &str, src: &str) -> PathBuf {
    t.compile(&["clang++", "-target", "x86_64-apple-macos13"], name, src, &["-O2"])
}

/// Link `inputs` into an x86_64 executable with the reference ld64.lld 23.
fn reference_link(sdk: &Sdk, out: &Path, inputs: &[&Path]) {
    let output = Command::new(reference_lld_path(Flavor::Ld64Lld))
        .args(["-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot", &sdk.path])
        .args(["-lSystem", "-o"])
        .arg(out)
        .args(inputs)
        .output()
        .unwrap();
    assert_success(&output, "reference ld64.lld");
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// `ld -r` coalesces weak definitions: when two objects both emit the same
/// C++ template/inline function (a weak, `weak_def_can_be_hidden` symbol),
/// Apple's ld64 `-r` keeps one copy and drops the other copy's code and
/// unwind records, and bald's own documentation says "losing copies of
/// duplicate weak definitions are left out". bald does so on arm64, but on
/// x86_64 (where clang emits an `__eh_frame` FDE for every function) the
/// losing copy's body survives as a local `l$discarded$weak$1$N` atom,
/// together with its FDE and compact-unwind entry: the FDE's reference keeps
/// it alive (the earlier repair stopped DWARF debug info from doing the same,
/// but not the unwind tables). Every final image linked from such a
/// relocatable object (Xcode's single-object prelink,
/// `GENERATE_MASTER_OBJECT_FILE`, is built with `ld -r`) then carries one dead
/// duplicate of each inline/template function per extra translation unit,
/// as an anonymous function with its own LC_FUNCTION_STARTS and
/// `__unwind_info` entries that debuggers and profilers report as unnamed
/// code. Here ld64.lld 23 linking bald's `-r` output gets a larger `__text`
/// than linking the same two objects directly. Found prelinking a small C++
/// project (shared `Vec<int>::sum` template) for x86_64. Likely
/// `crates/bald-macho-rel` (weak coalescing for `-r` keeps atoms an
/// `__eh_frame` FDE still names).
#[test]
fn x86_64_relocatable_link_drops_losing_weak_copies_with_unwind_tables() {
    if !have_clangxx() {
        eprintln!("skipping: needs clang++");
        return;
    }
    let t = Md::new();
    let header = "template <class T> struct Vec { T *p; unsigned n;\n\
                  __attribute__((noinline)) T sum() const { T s = 0; for (unsigned i = 0; i < n; i++) s += p[i]; return s; } };\n";
    let a = cxx_x86_64(
        &t,
        "a.cpp",
        &format!("{header}int fa(int *p, unsigned n) {{ Vec<int> v{{p, n}}; return v.sum(); }}\n"),
    );
    let b = cxx_x86_64(
        &t,
        "b.cpp",
        &format!("{header}int fb(int *p, unsigned n) {{ Vec<int> v{{p, n}}; return v.sum() + 1; }}\n"),
    );
    let main = cxx_x86_64(
        &t,
        "m.cpp",
        "int fa(int *, unsigned); int fb(int *, unsigned);\n\
         int main() { int x[2] = {1, 2}; return fa(x, 2) + fb(x, 2); }\n",
    );

    let relocatable = t.path("prelink.o");
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0", "-r", "-o"])
        .arg(&relocatable)
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert_success(&output, "bald -r");

    let sdk = Sdk::stand_in();
    let direct = t.path("direct");
    reference_link(&sdk, &direct, &[&a, &b, &main]);
    let prelinked = t.path("prelinked");
    reference_link(&sdk, &prelinked, &[&relocatable, &main]);

    let symbols = Command::new("llvm-nm").arg(&relocatable).output();
    if let Ok(symbols) = symbols {
        let text = String::from_utf8_lossy(&symbols.stdout);
        assert!(
            !text.contains("l$discarded$weak"),
            "the -r output keeps the losing copy of the weak template:\n{text}"
        );
    }
    assert_eq!(
        section_size(&prelinked, "__text"),
        section_size(&direct, "__text"),
        "linking bald's -r output must give the same __text as linking the objects directly"
    );
}
