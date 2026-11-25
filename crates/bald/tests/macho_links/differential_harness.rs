//! Round-44 ld64.lld differential harness findings (scratchpad/harness/macho): bald's
//! ld64.lld personality against the pinned LLD 23 ld64.lld, compared structurally
//! (load commands, header flags, binds, export trie, initializer tables, which input
//! defines each name), arm64 and x86-64.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{read_at_vmaddr, section, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A libSystem stub with what the inputs here import.
fn system_tbd(t: &Md) -> PathBuf {
    let system = t.path("libSystem.tbd");
    std::fs::write(
        &system,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ dyld_stub_binder, _printf ]\n...\n"
        ),
    )
    .unwrap();
    system
}

/// Links `inputs` for `arch` with `linker` into `out`, panicking on failure.
fn link(linker: &Path, arch: &str, platform: &str, out: &Path, inputs: &[&Path], extra: &[&str], what: &str) {
    let output = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", platform, platform])
        .args(extra)
        .arg("-o")
        .arg(out)
        .args(inputs)
        .output()
        .unwrap();
    assert_success(&output, what);
}

/// Severity: wrong-output. Input: compiler-generated (harness bucket
/// `INITSEC ref=__init_offsets bald=__mod_init_func`, every chained-fixup image
/// with a static initializer: `__attribute__((constructor))` C, C++ globals with
/// dynamic initialization).
///
/// ld64.lld (LLD 18 and 23, `config->emitInitOffsets = emitChainedFixups ||
/// -init_offsets`) and Apple's ld64 store an image's initializers as
/// `__TEXT,__init_offsets` (32-bit offsets, no fixups) whenever the image uses
/// chained fixups: with `-fixup_chains`, or by default for a macOS 13 arm64 or
/// x86-64 target. Bald converts them only for an explicit `-init_offsets`, so its
/// chained-fixup images keep a `__DATA_CONST,__mod_init_func` pointer table with a
/// rebase fixup per initializer: a different section and segment than both
/// references write (otool/dyld_info and other consumers see a different image;
/// the table's page is dirtied at load).
#[test]
fn ld64_chained_fixups_store_initializers_as_init_offsets() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let src = "int printf(const char *, ...);\nint s[1] = {101};\n\
               __attribute__((constructor)) static void ctor1(void) { printf(\"C1 %d\\n\", s[0]); }\n\
               int main(void) { return s[0]; }\n";
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let obj = t.compile(&["clang", "-target", triple.as_str()], &format!("main-{arch}.c"), src, &["-O1"]);
        for (label, platform, extra) in
            [("-fixup_chains", "11.0", &["-fixup_chains"][..]), ("macos 13 default", "13.0", &[][..])]
        {
            let mut seen = Vec::new();
            for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                let out = t.path(&format!("{arch}-{platform}.{who}"));
                link(linker, arch, platform, &out, &[&obj, &system], extra, &format!("{who} {arch} {label}"));
                let image = std::fs::read(&out).unwrap();
                seen.push((section(&image, "__init_offsets").is_some(), section(&image, "__mod_init_func").is_some()));
            }
            assert_eq!(seen[0], (true, false), "ld64.lld 23 {arch} {label} no longer writes __init_offsets");
            if seen[1] != seen[0] {
                wrong.push(format!("{arch} {label}: __init_offsets={} __mod_init_func={}", seen[1].0, seen[1].1));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "bald keeps a __mod_init_func pointer table in chained-fixup images:\n{}",
        wrong.join("\n")
    );
}

/// Severity: runtime. Input: compiler-generated (harness bucket `WIN s: ref=-
/// bald=<archive member> [bundle bl]`: a plug-in bundle linked with
/// `-bundle_loader <host>` and a static library holding its own copy of a
/// variable the host already defines and exports, as plug-ins that link a
/// helper library the host also links do).
///
/// ld64.lld (LLD 18 and 23) reads the `-bundle_loader` executable as a
/// dylib-like input that clang's driver passes before the objects and
/// libraries, so the host's export satisfies the bundle's reference to `_s`
/// and the archive member is never loaded: the bundle binds `_s` to the main
/// executable (ordinal -1) and shares the host's variable. Bald still loads the
/// member and defines `_s` inside the bundle, so the plug-in reads and writes a
/// private copy (initialized to 101) instead of the host's (900), and runs the
/// member's initializers.
#[test]
fn ld64_bundle_loader_definition_is_not_replaced_by_an_archive_member() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let host_o = t.compile(
            &target,
            &format!("host-{arch}.c"),
            "int s[1] = {900};\nint main(void) { return 0; }\n",
            &["-O1"],
        );
        let plugin = t.compile(
            &target,
            &format!("plugin-{arch}.c"),
            "extern int s[];\nint entry(void) { return s[0]; }\n",
            &["-O1"],
        );
        let member = t.compile(&target, &format!("helper-{arch}.c"), "int s[1] = {101};\n", &["-O1"]);
        let archive = t.path(&format!("libhelper-{arch}.a"));
        let ar = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&member).output().unwrap();
        assert_success(&ar, "llvm-ar");
        let host = t.path(&format!("host-{arch}"));
        link(&reference, arch, "11.0", &host, &[&host_o, &system], &[], "lld host");
        let host_arg = host.to_str().unwrap();
        let mut defines = Vec::new();
        for (who, linker) in [("lld", &reference), ("bald", &bald)] {
            let out = t.path(&format!("plugin-{arch}.{who}"));
            link(
                linker,
                arch,
                "11.0",
                &out,
                &[&plugin, &archive, &system],
                &["-bundle", "-bundle_loader", host_arg],
                &format!("{who} {arch}"),
            );
            let image = std::fs::read(&out).unwrap();
            defines.push(symbol_table(&image).iter().any(|s| s.name == "_s" && s.n_type & 0x0e == 0x0e));
        }
        assert!(!defines[0], "ld64.lld 23 {arch} now loads the archive member");
        if defines[1] {
            wrong.push(arch);
        }
    }
    assert!(wrong.is_empty(), "bald defines _s from the archive instead of binding to the bundle loader: {wrong:?}");
}

/// Severity: runtime. Input: compiler-generated (harness bucket `WIN s:
/// ref=Lo:s=D bald=b:s=W`, with `INIT bald- C1` / `WIN s: ref=Lb:s=D
/// bald=zero` in the same root: a static library listed before an object, where
/// the library member or the object is LLVM bitcode, `-flto` or `-flto=thin`).
///
/// ld64.lld (18 and 23) loads archives in command-line order: when it reaches
/// `libhelper.a`, `_s` is still undefined (only main.o has been read), so the
/// member defining `_s = 101` (and its initializer) is loaded; the later
/// object's weak `_s = 202` then loses to the member's strong definition. Bald
/// does the same for native inputs, but when the later object (or the member)
/// is bitcode (or main.o is) it lets that later definition keep the member out: the image
/// holds `_s = 202` and none of the member's code or initializers, where
/// ld64.lld's holds 101. Same with a later COMMON (`int s[1];` with -fcommon),
/// which then zero-fills `_s`.
#[test]
fn ld64_archive_member_is_extracted_before_a_later_bitcode_definition() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let bald = bald_executable();
    let strong = 101u32.to_le_bytes();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let main_src = "extern int s[];\nint main(void) { return s[0]; }\n";
        let main = t.compile(&target, &format!("main-{arch}.c"), main_src, &["-O1"]);
        let thin_main = t.compile(&target, &format!("thinmain-{arch}.c"), main_src, &["-O1", "-flto=thin"]);
        for (main_mode, member_mode, later_mode) in
            [("", "", "-flto"), ("", "", "-flto=thin"), ("", "-flto=thin", ""), ("-flto=thin", "", "")]
        {
            let label = format!("{arch} main{main_mode} member{member_mode} later{later_mode}");
            let tag = label.replace([' ', '='], "_");
            let main = if main_mode.is_empty() { &main } else { &thin_main };
            let mut flags = vec!["-O1"];
            if !member_mode.is_empty() {
                flags.push(member_mode);
            }
            let member = t.compile(&target, &format!("helper{tag}.c"), "int s[1] = {101};\n", &flags);
            let archive = t.path(&format!("libhelper{tag}.a"));
            let ar = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&member).output().unwrap();
            assert_success(&ar, "llvm-ar");
            let mut flags = vec!["-O1"];
            if !later_mode.is_empty() {
                flags.push(later_mode);
            }
            let later =
                t.compile(&target, &format!("later{tag}.c"), "__attribute__((weak)) int s[1] = {202};\n", &flags);
            let mut values = Vec::new();
            for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                let out = t.path(&format!("{tag}.{who}"));
                link(linker, arch, "11.0", &out, &[main, &archive, &later, &system], &[], &format!("{who} {label}"));
                let image = std::fs::read(&out).unwrap();
                let sym = symbol_table(&image).into_iter().find(|s| s.name == "_s" && s.n_type & 0x0e == 0x0e);
                let value = sym.and_then(|s| read_at_vmaddr(&image, s.n_value, 4));
                values.push(value.is_some_and(|v| v == strong));
            }
            assert!(values[0], "ld64.lld 23 {label} no longer takes the archive member's _s");
            if !values[1] {
                wrong.push(label);
            }
        }
    }
    assert!(wrong.is_empty(), "bald keeps the archive member out for a later definition:\n{}", wrong.join("\n"));
}

/// Writes a one-library TAPI v4 stub exporting `strong` and `weak` symbols.
fn tbd(t: &Md, name: &str, install: &str, strong: &[&str], weak: &[&str]) -> PathBuf {
    let path = t.path(name);
    let mut text = format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\nexports:\n  - targets: {TARGETS}\n"
    );
    if !strong.is_empty() {
        text += &format!("    symbols: [ {} ]\n", strong.join(", "));
    }
    if !weak.is_empty() {
        text += &format!("    weak-symbols: [ {} ]\n", weak.join(", "));
    }
    std::fs::write(&path, text + "...\n").unwrap();
    path
}

/// Severity: wrong-output. Input: compiler-generated (harness bucket `EXPORT
/// bald+ reexport _s [weak_def] (from y:s=D)`: a dylib that re-exports, through
/// `-exported_symbol`, a symbol two of its dylibs export, the first strongly and
/// the second as a weak definition, as C++ inline/template symbols are).
///
/// ld64.lld 23 binds `_s` to the first dylib (strong) and re-exports it from
/// there with a plain `EXPORT_SYMBOL_FLAGS_REEXPORT` entry; the image has no
/// weak definitions, so no `MH_WEAK_DEFINES`/`MH_BINDS_TO_WEAK`. Bald also
/// re-exports `_s` from the first dylib (and binds it there) but flags the
/// trie entry `weak_def` and sets both header flags, taking the weakness from
/// the second library's definition, which the image does not use: dyld treats
/// the re-export as coalescible and the image as one with weak definitions.
#[test]
fn ld64_reexported_export_list_symbol_takes_weakness_from_the_dylib_it_binds_to() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let first = tbd(&t, "libfirst.tbd", "@rpath/libfirst.dylib", &["_s"], &[]);
    let second = tbd(&t, "libsecond.tbd", "@rpath/libsecond.dylib", &[], &["_s"]);
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let main = t.compile(
            &["clang", "-target", triple.as_str()],
            &format!("entry-{arch}.c"),
            "extern int s[];\nint entry(void) { return s[0]; }\n",
            &["-O1"],
        );
        let mut flags = Vec::new();
        for (who, linker) in [("lld", &reference), ("bald", &bald)] {
            let out = t.path(&format!("libout-{arch}.{who}.dylib"));
            let extra = [
                "-dylib",
                "-install_name",
                "@rpath/libout.dylib",
                "-exported_symbol",
                "_s",
                "-exported_symbol",
                "_entry",
            ];
            link(linker, arch, "11.0", &out, &[&main, &first, &second, &system], &extra, &format!("{who} {arch}"));
            let image = std::fs::read(&out).unwrap();
            flags.push(u32::from_le_bytes(image[24..28].try_into().unwrap()) & 0x18000);
        }
        assert_eq!(flags[0], 0, "ld64.lld 23 {arch} now marks the image MH_WEAK_DEFINES/MH_BINDS_TO_WEAK");
        if flags[1] != 0 {
            wrong.push(format!("{arch}: flags {:#x}", flags[1]));
        }
    }
    assert!(
        wrong.is_empty(),
        "bald marks the strong re-export weak (MH_WEAK_DEFINES 0x8000 / MH_BINDS_TO_WEAK 0x10000):\n{}",
        wrong.join("\n")
    );
}

/// Severity: wrong-output. Input: compiler-generated (found probing the reverse
/// input order of the harness bucket `BIND bald+ _s weakbind [dylib]`, whose
/// own order is an LLD artifact: one translation unit compiled with hidden
/// visibility, e.g. `-fvisibility=hidden`, and one with default visibility both
/// holding the same weak definition, as C++ inline variables and template
/// statics do, the default-visibility one built with `-flto` or `-flto=thin`).
///
/// ld64 and ld64.lld coalesce weak definitions to the least restrictive
/// visibility: a weak `private_extern` copy and a weak default copy give an
/// exported weak `_s`, and ld64.lld 23 writes exactly that for the native object
/// followed by the bitcode one (bald too when both are native). Bald, when the
/// default-visibility copy is bitcode, keeps the first copy's `private_extern`:
/// `_s` is missing from the dylib's export trie (N_PEXT in its symbol table), so
/// clients that link against the dylib cannot find it.
#[test]
fn ld64_weak_hidden_native_copy_does_not_hide_a_bitcode_default_copy() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = system_tbd(&t);
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let user = t.compile(
            &target,
            &format!("user-{arch}.c"),
            "extern int s[];\nint entry(void) { return s[0]; }\n",
            &["-O1"],
        );
        let hidden = t.compile(
            &target,
            &format!("hidden-{arch}.c"),
            "__attribute__((weak, visibility(\"hidden\"))) int s[1] = {1};\nint hidden_user(void) { return s[0]; }\n",
            &["-O1"],
        );
        for mode in ["-flto", "-flto=thin"] {
            let label = format!("{arch}{mode}");
            let tag = label.replace('=', "_");
            let visible = t.compile(
                &target,
                &format!("visible{tag}.c"),
                "__attribute__((weak)) int s[1] = {2};\nint visible_user(void) { return s[0]; }\n",
                &["-O1", mode],
            );
            let mut exported = Vec::new();
            for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                let out = t.path(&format!("lib{tag}.{who}.dylib"));
                link(
                    linker,
                    arch,
                    "11.0",
                    &out,
                    &[&user, &hidden, &visible, &system],
                    &["-dylib", "-install_name", "@rpath/libout.dylib"],
                    &format!("{who} {label}"),
                );
                let image = std::fs::read(&out).unwrap();
                exported.push(
                    symbol_table(&image)
                        .iter()
                        .any(|s| s.name == "_s" && s.n_type & 0x0e == 0x0e && s.n_type & 0x11 == 0x01),
                );
            }
            assert!(exported[0], "ld64.lld 23 {label} no longer exports the coalesced weak _s");
            if !exported[1] {
                wrong.push(label);
            }
        }
    }
    assert!(wrong.is_empty(), "bald makes the coalesced weak _s private_extern: {wrong:?}");
}
