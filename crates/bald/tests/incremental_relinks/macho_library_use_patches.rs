//! Round-37 Mach-O incremental audit: `--incremental` patches compared
//! with a fresh bald link and ld64.lld 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, llvm_tool};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A stand-in SDK: libSystem, and `libp.dylib` exporting `_p1` and the weak
/// definition `_pw`.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    for (file, install, symbols, weak) in [
        ("libSystem.tbd", "libSystem.B.dylib", "_puts, _printf, dyld_stub_binder", ""),
        ("libp.tbd", "libp.dylib", "_p1", "\n    weak-symbols: [ _pw ]"),
    ] {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/{install}'\n\
                 exports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]{weak}\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

/// Whether the image's load command for `libp.dylib` is `LC_LOAD_WEAK_DYLIB`.
fn libp_weak(image: &Path) -> bool {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut at = 32;
    for _ in 0..u32_at(16) {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            if name.split(|&b| b == 0).next().unwrap().ends_with(b"libp.dylib") {
                return cmd != 0xc;
            }
        }
        at += size;
    }
    panic!("no load command for libp.dylib in {}", image.display());
}

struct Edit {
    cached: PathBuf,
    fresh: PathBuf,
    reference: Option<PathBuf>,
    stats: String,
}

/// Compile `fixed` and `first` for `arch`, link them `--incremental` with a
/// private cache, then recompile `second` in place of `first` and relink
/// with the same cache. The final inputs are also linked fresh by bald and
/// by ld64.lld 23 (when present).
fn edit(
    arch: &str,
    version: &str,
    (fixed, fixed_flags): (&str, &[&str]),
    first: &str,
    second: &str,
    flags: &[&str],
) -> Option<(Md, Edit)> {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return None;
    }
    let t = Md::new();
    let root = sdk(&t);
    let triple = format!("{arch}-apple-macos11");
    let target = ["clang", "-target", triple.as_str()];
    let fixed = t.compile(&target, "fixed.c", fixed, &[&["-O1"], fixed_flags].concat());
    let link = |linker: &Path, out: &Path, cache: Option<&Path>, edited: &Path| {
        let mut command = Command::new(linker);
        match cache {
            Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
            None => command.env("BALD_CACHE", "0"),
        };
        let output = command
            .args(["-arch", arch, "-platform_version", "macos", version, version, "-syslibroot"])
            .arg(&root)
            .args(["-lSystem", "-lp"])
            .args(flags)
            .arg("-o")
            .arg(out)
            .arg(edited)
            .arg(&fixed)
            .output()
            .unwrap();
        assert_success(&output, "link");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let bald = bald_executable();
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let edited = t.compile(&target, "edited.c", first, &["-O1"]);
    link(&bald, &cached, Some(&cache), &edited);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let edited = t.compile(&target, "edited.c", second, &["-O1"]);
    let stats = link(&bald, &cached, Some(&cache), &edited);
    let fresh = t.path("fresh");
    link(&bald, &fresh, None, &edited);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let reference = reference.is_file().then(|| {
        let out = t.path("reference");
        link(&reference, &out, None, &edited);
        out
    });
    let stats = stats
        .lines()
        .filter(|line| line.contains("patch-place") || line.contains("declined") || line.contains("replan"))
        .collect::<Vec<_>>()
        .join("\n");
    Some((t, Edit { cached, fresh, reference, stats }))
}

/// Severity: wrong-output. Input: compiler-generated (round-37 Mach-O
/// `--incremental` structural fuzzer: round-36 seed 4023, which matched in
/// round 36, and seed 4102 reduced: one object defines `pw`, a function
/// libp also exports, and the edited object calls it next to libp's `p1`).
/// The edited object's last strong libp reference becomes `weak_import`.
/// A reference that a definition in the image satisfies is not a libp use,
/// so ld64.lld 23 and bald's full link make libp `LC_LOAD_WEAK_DYLIB`.
/// The incremental state records the image's own definition as an import
/// with a strong user (relinking without the call is declined with "nothing
/// uses _p1 any more, which the image imports"), and the patch
/// (`patch-place`; strength in `crates/bald-macho-incr-imports`
/// `policy::rewrite`) counts that user as a strong libp reference: the
/// patched image loads libp strongly and refuses to launch where libp is
/// absent. Fails for a weak (coalesced with libp's weak `_pw`) and a strong
/// local definition, with opcode and chained fixups, arm64 and x86-64.
#[test]
fn macho_patch_does_not_count_a_locally_defined_dylib_export_as_a_strong_library_use() {
    const FIRST: &str = "int p1(void); int pw(void);\nint g(void) { return p1() + pw(); }\n";
    const SECOND: &str = "extern int p1(void) __attribute__((weak_import)); int pw(void);\n\
                          int g(void) { return (p1 ? p1() : 0) + pw(); }\n";
    for definition in ["__attribute__((weak)) int pw(void) { return 70; }\n", "int pw(void) { return 70; }\n"] {
        for (arch, version) in [("arm64", "13.0"), ("arm64", "11.0"), ("x86_64", "11.0")] {
            let Some((_t, out)) = edit(arch, version, (definition, &[]), FIRST, SECOND, &["-bundle"]) else {
                return;
            };
            let label = format!("{arch} {version}, {}", definition.trim());
            assert!(libp_weak(&out.fresh), "{label}: bald's full link weak-links libp");
            if let Some(reference) = &out.reference {
                assert!(libp_weak(reference), "{label}: ld64.lld 23 weak-links libp");
            }
            assert!(libp_weak(&out.cached), "{label}: the patched image loads libp strongly ({})", out.stats);
        }
    }
}

/// Whether the image's export trie holds `name`.
fn exports(image: &Path, name: &str) -> bool {
    let output = llvm_tool("llvm-objdump").args(["--macho", "--exports-trie"]).arg(image).output().unwrap();
    assert_success(&output, "llvm-objdump");
    String::from_utf8_lossy(&output.stdout).lines().any(|line| line.split_whitespace().nth(1) == Some(name))
}

/// Severity: wrong-output. Input: compiler-generated (round-37 Mach-O
/// `--incremental` structural fuzzer, seed 4064 reduced: an executable
/// whose `-flto` object defines a function that only a native object
/// calls; the edit removes that call).
/// LTO internalizes a bitcode definition that no native object or dylib
/// references, so ld64.lld 23 and bald's full link do not export `_h`
/// from the executable once the native caller is gone. The patch
/// (`patch-place`) keeps the LTO output generated while the native
/// reference existed, so the patched executable still exports `_h` (visible
/// to `dlsym` and `-bundle_loader` bundles). Removing a native weak copy of
/// a bitcode weak definition goes the same way and also leaves
/// `MH_WEAK_DEFINES | MH_BINDS_TO_WEAK` set; the open round-36 test covers
/// the opposite edit (a native strong definition added over a bitcode weak
/// one). arm64 and x86-64, with and without `-dead_strip`.
#[test]
fn macho_patch_reinternalizes_a_bitcode_definition_whose_last_native_reference_goes() {
    const BITCODE: &str = "int puts(const char *);\n\
                           int h(void) { puts(\"h\"); return 3; }\n\
                           int g(void);\n\
                           int main(void) { return g(); }\n";
    const FIRST: &str = "int h(void);\nint g(void) { return h(); }\n";
    const SECOND: &str = "int g(void) { return 2; }\n";
    for (arch, flags) in [("arm64", &[][..]), ("x86_64", &["-dead_strip"][..])] {
        let Some((_t, out)) = edit(arch, "13.0", (BITCODE, &["-flto"]), FIRST, SECOND, flags) else {
            return;
        };
        assert!(!exports(&out.fresh, "_h"), "{arch}: bald's full link internalizes h");
        if let Some(reference) = &out.reference {
            assert!(!exports(reference, "_h"), "{arch}: ld64.lld 23 internalizes h");
        }
        assert!(!exports(&out.cached, "_h"), "{arch}: the patched executable still exports _h ({})", out.stats);
    }
}

/// The Mach-O header's `flags` word.
fn header_flags(image: &Path) -> u32 {
    let data = std::fs::read(image).unwrap();
    u32::from_le_bytes(data[24..28].try_into().unwrap())
}

const MH_WEAK_DEFINES: u32 = 0x8000;

/// Severity: wrong-output. Input: compiler-generated (round-37 Mach-O
/// `--incremental` structural fuzzer, seeds 30188 and 30219 reduced: a
/// chained-fixup image with a strong definition of `pw`, which libp
/// exports as a weak definition, the way programs replace libc++abi's weak
/// `operator new`; the edit adds an exported function).
/// A strong definition that overrides a dylib's weak definition makes
/// ld64.lld 23 and bald's full link set `MH_WEAK_DEFINES`, which tells dyld
/// to consult the image when it coalesces weak definitions (with chained
/// fixups there is no weak-bind stream to carry a strong-override entry).
/// When the edit changes the export trie, the patch recomputes the flag
/// from the trie's weak exports alone (`crates/bald-macho-incr/src/patch.rs`,
/// the `if let Some(exports)` block before `policy::rewrite`), so it clears
/// the flag: dyld then binds libp's own uses of `pw` to libp's weak copy
/// instead of the image's override. The same happens when the edit itself
/// adds the override. Opcode-fixup images decline ("changed exports need a
/// fresh classic weak-bind stream"). arm64 and x86-64.
#[test]
fn macho_chained_patch_keeps_weak_defines_for_a_strong_override_of_a_dylib_weak_definition() {
    const OVERRIDE: &str = "int pw(void) { return 7; }\nint fb(void) { return pw(); }\n";
    const FIRST: &str = "int g(void) { return 1; }\n";
    const SECOND: &str = "int g(void) { return 2; }\nint added(void) { return 5; }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = edit(arch, "13.0", (OVERRIDE, &[]), FIRST, SECOND, &["-bundle"]) else {
            return;
        };
        let fresh = header_flags(&out.fresh);
        assert_ne!(fresh & MH_WEAK_DEFINES, 0, "{arch}: a full link overrides libp's weak _pw");
        if let Some(reference) = &out.reference {
            assert_ne!(header_flags(reference) & MH_WEAK_DEFINES, 0, "{arch}: ld64.lld 23 agrees");
        }
        assert_ne!(
            header_flags(&out.cached) & MH_WEAK_DEFINES,
            0,
            "{arch}: patched header flags {:#x}, fresh {fresh:#x}: {}",
            header_flags(&out.cached),
            out.stats
        );
    }
}
