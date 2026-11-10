//! Round-36 Mach-O incremental audit: `--incremental` patches compared
//! structurally with a fresh bald link and ld64.lld 23.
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
        ("libSystem.tbd", "libSystem.B.dylib", "_puts, _printf, __tlv_bootstrap, dyld_stub_binder", ""),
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

/// The Mach-O header's `flags` word.
fn header_flags(image: &Path) -> u32 {
    let data = std::fs::read(image).unwrap();
    u32::from_le_bytes(data[24..28].try_into().unwrap())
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
        .filter(|line| line.contains("patch-place") || line.contains("declined"))
        .collect::<Vec<_>>()
        .join("\n");
    Some((t, Edit { cached, fresh, reference, stats }))
}

const MH_BINDS_TO_WEAK: u32 = 0x1_0000;

/// Severity: wrong-output. Input: compiler-generated (round-36 Mach-O
/// `--incremental` structural fuzzer, seeds 175, 1024 and 1106 reduced: an
/// image with chained fixups that calls `pw`, a definition its linked
/// dylib exports weakly, then an edit to an unrelated object).
/// A reference to a dylib's weak definition is a binding dyld must coalesce,
/// so ld64.lld 23 and bald's full link set `MH_BINDS_TO_WEAK`. The patch
/// rewrites the header flag of a chained-fixup image from the weak-lookup
/// (ordinal -3) imports alone (`crates/bald-macho-incr/src/patch.rs`, the
/// `None =>` chained arm calling `weak::mark_header`), so the flag the full
/// link set for the imported weak definition is cleared, on arm64 and
/// x86-64 alike. Classic (opcode) images keep it.
#[test]
fn macho_chained_patch_keeps_binds_to_weak_for_a_dylib_weak_definition() {
    const CALLER: &str = "int pw(void);\nint m(void) { return pw(); }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = edit(
            arch,
            "13.0",
            (CALLER, &[]),
            "int g(int x) { return x + 1; }\n",
            "int g(int x) { return x + 2; }\n",
            &["-bundle"],
        ) else {
            return;
        };
        let fresh = header_flags(&out.fresh);
        assert_ne!(fresh & MH_BINDS_TO_WEAK, 0, "{arch}: a full link binds to libp's weak _pw");
        if let Some(reference) = &out.reference {
            assert_eq!(header_flags(reference) & MH_BINDS_TO_WEAK, MH_BINDS_TO_WEAK, "{arch}: ld64.lld 23 agrees");
        }
        assert_eq!(
            header_flags(&out.cached) & MH_BINDS_TO_WEAK,
            MH_BINDS_TO_WEAK,
            "{arch}: patched header flags {:#x}, fresh {fresh:#x}: {}",
            header_flags(&out.cached),
            out.stats
        );
    }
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

/// Severity: wrong-output. Input: compiler-generated (round-36 Mach-O
/// `--incremental` structural fuzzer, seeds 2124, 2246 and 4151 reduced:
/// an executable with a `-flto` object whose only function is unused, so
/// LTO drops it, and which is libp's only user).
/// ld64.lld 23 and bald's full link decide libp's load command from the
/// bitcode's declarations although the code is dropped: (a) an LTO-only
/// `weak_import` reference of `p1` makes libp `LC_LOAD_WEAK_DYLIB`; (b) an
/// LTO-only strong call keeps libp `LC_LOAD_DYLIB` (and `_p1` strong) next
/// to a native `weak_import` user. The incremental state records only the
/// native objects' declarations, so a patch recomputes libp's strength
/// without the bitcode's: (a) an edit to an unrelated native object turns
/// libp into a strong load (the patched program refuses to launch without
/// libp), (b) an edit to the native weak user weakens libp and `_p1` (it
/// launches where the reference refuses to). Native dead-stripped
/// declarations are kept correctly; the open audit35_nonelf test covers
/// dead references a patch adds. Likely the recorded library declarations
/// in `crates/bald-macho-incr-imports` / `bald-macho-incr-record`.
#[test]
fn macho_patch_keeps_library_strength_only_lto_dropped_code_declares() {
    const LTO_WEAK: &str = "extern int p1(void) __attribute__((weak_import));\n\
                            int unused(void) { return p1 ? p1() : 0; }\n";
    const LTO_STRONG: &str = "int p1(void);\nint unused(void) { return p1(); }\n";
    let plain = |n: u32| format!("int main(void) {{ return {n}; }}\n");
    let weak_user = |n: u32| {
        format!(
            "extern int p1(void) __attribute__((weak_import));\n\
             int main(void) {{ return {n} + (p1 ? 1 : 0); }}\n"
        )
    };
    let cases = [
        ("lto-only weak reference", LTO_WEAK, plain(1), plain(2), true),
        ("lto-only strong reference", LTO_STRONG, weak_user(1), weak_user(2), false),
    ];
    for (label, bitcode, first, second, weak) in &cases {
        for arch in ["arm64", "x86_64"] {
            let Some((_t, out)) = edit(arch, "13.0", (bitcode, &["-flto"]), first, second, &[]) else {
                return;
            };
            assert_eq!(libp_weak(&out.fresh), *weak, "{label}, {arch}: bald's full link");
            if let Some(reference) = &out.reference {
                assert_eq!(libp_weak(reference), *weak, "{label}, {arch}: ld64.lld 23");
            }
            assert_eq!(libp_weak(&out.cached), *weak, "{label}, {arch}: the patched libp load: {}", out.stats);
        }
    }
}

/// The image's `__text` disassembly with symbolic comments.
fn disassembly(image: &Path) -> String {
    let output = llvm_tool("llvm-objdump").args(["--macho", "-d", "--no-show-raw-insn"]).arg(image).output().unwrap();
    assert_success(&output, "llvm-objdump");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (round-36 Mach-O
/// `--incremental` structural fuzzer, seed 7028 reduced: an executable
/// with a `-flto` object defining `__attribute__((weak)) wf` and a caller
/// `f0`; an edit to a native object adds a strong `wf`).
/// A strong definition overrides the weak one: ld64.lld 23 and bald's full
/// link run LTO with the native `wf` prevailing, so `f0` branches to the
/// strong `_wf`. When the bitcode's weak copy prevailed in the earlier
/// link, LTO inlined it into `f0`; the native object's edit is patched in
/// place (`patch-place`) and keeps that generated code, so the patched `f0`
/// still prints "weak wf" while every other caller reaches the strong one.
/// For a native weak copy the patch declines ("b.o defines _wf, defined
/// elsewhere"); the bitcode's weak copy is missing from the recorded weak
/// copies (the state holds the LTO output, where `wf` was internalized), so
/// the patch's weak-definition check (`crates/bald-macho-incr-place`,
/// `bald-macho-incr-live` `weak`) passes. Fails on arm64 and x86-64.
#[test]
fn macho_patch_declines_a_strong_definition_overriding_a_bitcode_weak_copy() {
    const BITCODE: &str = "int puts(const char *);\n\
                           __attribute__((weak)) int wf(void) { puts(\"weak wf\"); return 0; }\n\
                           int f0(void) { return wf(); }\n\
                           int g(void);\n\
                           int main(void) { return f0() + g(); }\n";
    const BEFORE: &str = "int g(void) { return 1; }\n";
    const AFTER: &str = "int puts(const char *);\n\
                         int wf(void) { puts(\"strong wf\"); return 1; }\n\
                         int g(void) { return 2; }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = edit(arch, "13.0", (BITCODE, &["-flto"]), BEFORE, AFTER, &[]) else {
            return;
        };
        let weak_body = "literal pool for: \"weak wf\"";
        assert!(!disassembly(&out.fresh).contains(weak_body), "{arch}: a full link drops the weak copy");
        if let Some(reference) = &out.reference {
            assert!(!disassembly(reference).contains(weak_body), "{arch}: ld64.lld 23 drops the weak copy");
        }
        let patched = disassembly(&out.cached);
        assert!(
            !patched.contains(weak_body),
            "{arch}: the patched image still runs the overridden weak wf ({}):\n{patched}",
            out.stats
        );
    }
}
