#![cfg(target_os = "linux")]
//! Mach-O coalescing audit regressions (round 33): clang-compiled inputs
//! mixing objects and archive members, linked with bald as ld64.lld and
//! checked against the pinned ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{read_at_vmaddr, section, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

/// A stand-in SDK with a libSystem stub.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    root
}

fn link(program: &Path, arch: &str, root: &Path, out: &Path, inputs: &[&str], cache: bool) -> Output {
    Command::new(program)
        .env("BALD_CACHE", if cache { root.join("link-cache") } else { PathBuf::from("0") })
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
        .arg(root)
        .arg("-lSystem")
        .arg("-o")
        .arg(out)
        .args(inputs)
        .output()
        .unwrap()
}

/// What a test observes in an image: the functions `__mod_init_func` lists,
/// in the order dyld runs them (no chained fixups, so each slot holds an
/// address), and the value of the coalesced weak `_pick`.
fn observe(image: &Path) -> (Vec<String>, u32) {
    let data = std::fs::read(image).unwrap();
    let symbols = symbol_table(&data);
    let inits = section(&data, "__mod_init_func").expect("an initializer table");
    let start = inits.file_offset as usize;
    let order = data[start..start + inits.size as usize]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&slot| {
            let address = u64::from_le_bytes(slot);
            (symbols.iter())
                .find(|s| s.n_type & 0x0e == 0x0e && s.n_value == address)
                .map_or_else(|| format!("{address:#x}"), |s| s.name.clone())
        })
        .collect();
    let pick = symbols.iter().find(|s| s.name == "_pick").expect("_pick is defined");
    let value = read_at_vmaddr(&data, pick.n_value, 4).expect("_pick has contents");
    (order, u32::from_le_bytes(value.try_into().unwrap()))
}

/// Severity: runtime. Input: compiler-generated.
///
/// ld64.lld 23 loads an archive member as soon as it reaches the archive on
/// the command line, when a name the member defines is already undefined
/// (`ArchiveFile::fetch` from `addLazyArchive`), so the member's sections
/// and definitions come before those of every later input. With
/// `main.o liba.a b.o` (and with `main.o liba.a -force_load libb.a`), where
/// `main.o` calls `use_a` from `liba.a(a.o)` and `use_b` from `b.o`, and
/// both `a.o` and `b.o` have a constructor and a weak definition of
/// `int pick` (1 and 2), ld64.lld runs `ctor_a` before `ctor_b` and keeps
/// `a.o`'s `pick = 1` (`-t` lists `main.o, liba.a(a.o), b.o`). bald (arm64
/// and x86_64) materializes lazily extracted members after every input it
/// loads eagerly (plain objects, `-force_load` and `-all_load` archives;
/// `extract_archive_members_cached` in `crates/bald-macho-driver-archive`
/// appends them to `objects`), so `b.o` comes first: `ctor_b` runs before
/// `ctor_a` and the image keeps `pick = 2`. Static-initializer order and the
/// coalesced weak definition are runtime-visible, and requirement 1 of
/// docs/output-order-policy.md keeps weak resolution on LLD's rule. Builds
/// that list `-force_load` libraries after `-l` libraries (CocoaPods/Xcode
/// `OTHER_LDFLAGS`) hit the second form. Found by differential fuzzing of
/// native and bitcode coalescable C++ definitions; the same happens with
/// `-flto` (full or thin) members.
#[test]
fn lazily_loaded_archive_member_precedes_later_inputs() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let cc = |name: &str, src: &str| {
            t.compile(&["clang", "-target", &target], &format!("{name}_{arch}.c"), src, &["-O1"])
        };
        cc("main", "int use_a(void), use_b(void);\nint main(void) { return use_a() + use_b(); }\n");
        for side in ["a", "b"] {
            let value = if side == "a" { 1 } else { 2 };
            let object = cc(
                side,
                &format!(
                    "int puts(const char *);\n__attribute__((weak)) int pick = {value};\n\
                     __attribute__((constructor)) void ctor_{side}(void) {{ puts(\"{side}\"); }}\n\
                     int use_{side}(void) {{ return pick; }}\n"
                ),
            );
            t.archive(&format!("lib{side}_{arch}.a"), &[&object]);
        }
        let main = format!("main_{arch}.o");
        let liba = format!("liba_{arch}.a");
        let b = format!("b_{arch}.o");
        let libb = format!("libb_{arch}.a");
        let dir = t.path("");
        for (tag, inputs, a_first, pick) in [
            ("object", vec![main.as_str(), liba.as_str(), b.as_str()], true, 1),
            ("force_load", vec![main.as_str(), liba.as_str(), "-force_load", libb.as_str()], true, 1),
            ("archive_before_requester", vec![liba.as_str(), main.as_str(), b.as_str()], true, 1),
            ("eager_definition_before_requester", vec![liba.as_str(), b.as_str(), main.as_str()], true, 2),
            ("archive_last", vec![main.as_str(), b.as_str(), liba.as_str()], false, 2),
        ] {
            let inputs: Vec<String> = (inputs.iter())
                .map(|i| if i.starts_with('-') { i.to_string() } else { dir.join(i).display().to_string() })
                .collect();
            let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            let reference = t.path(&format!("ref_{tag}_{arch}"));
            let out = link(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &inputs, false);
            assert_success(&out, "reference ld64.lld");
            let expected = observe(&reference);
            let order = if a_first { ["_ctor_a", "_ctor_b"] } else { ["_ctor_b", "_ctor_a"] };
            assert_eq!(expected, (order.map(str::to_owned).to_vec(), pick), "{arch} {tag}: reference");
            // Different output paths prevent a whole-link cache hit from
            // hiding mistakes in the retained archive-selection plan.
            for (attempt, cache) in [false, true, true].into_iter().enumerate() {
                let ours = t.path(&format!("bald_{tag}_{arch}_{attempt}"));
                let out = link(&bald_executable(), arch, &root, &ours, &inputs, cache);
                assert_success(&out, "bald");
                let got = observe(&ours);
                if got != expected {
                    failures
                        .push(format!("{arch} {tag} attempt {attempt}: initializers {:?}, pick = {}", got.0, got.1));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "ld64.lld 23 loads liba.a(a.o) when it reaches liba.a, before b.o, so ctor_a runs first and a.o's weak \
         `pick = 1` is kept; bald placed the lazily loaded member after the later input: {failures:?}"
    );
}
