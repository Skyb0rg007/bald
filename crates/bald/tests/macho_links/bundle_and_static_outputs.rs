#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 34, MACHOKINDS): less common output
//! kinds (`-bundle`, `-static`), deployment-target-dependent choices and
//! platform variants, compared with ld64.lld 23 and ld64 (ld64-954,
//! `apple-oss-distributions/ld64` main) where ld64.lld does not implement
//! an option.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};

const TARGETS: &str = "[ arm64-macos, x86_64-macos, arm64-ios, arm64-ios-simulator, arm64-tvos, arm64-watchos ]";

/// A libSystem stub exporting `_puts` for every target the tests use.
fn system_stub(t: &Md) -> PathBuf {
    let path = t.path("libSystem.tbd");
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ _puts ]\n...\n"
        ),
    )
    .unwrap();
    path
}

/// Assemble `source` for `triple` with llvm-mc.
fn assemble(t: &Md, triple: &str, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("llvm-mc")
        .args([&format!("-triple={triple}"), "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path)
        .output()
        .unwrap();
    assert_success(&out, "llvm-mc");
    object
}

fn bald(args: &[&str], inputs: &[&Path], out: &Path) -> Output {
    Command::new(bald_executable()).env("BALD_CACHE", "0").args(args).arg("-o").arg(out).args(inputs).output().unwrap()
}

fn load_commands(image: &Path) -> String {
    objdump(&["--macho", "--private-headers"], image)
}

/// A function calling an import and data holding pointers: the image needs
/// a rebase and a bind.
const POINTERS: &str = "\t.globl _main\n_main:\n\tbl _puts\n\tret\n\
                        \t.data\n\t.p2align 3\n_d:\n\t.quad _main\n\t.quad _puts\n";

/// Severity: wrong-output (low; loader-visible fixup format). Input: any.
///
/// Both references back-deploy chained fixups to the first device OS
/// releases whose dyld reads them: ld64's `supportsChainedFixups` is
/// `{mac12_0, iOS_13_4, tvOS_14_0, watchOS_7_0, iOS_sim_15_0, ...}`
/// (rdar://85572905 "Backdeploy chained fixups to 13.4"), and ld64.lld 23's
/// `shouldEmitChainedFixups` table has iOS 13.4, tvOS 14.0, watchOS 7.0.
/// Both write LC_DYLD_CHAINED_FIXUPS for an arm64 iOS 14.0, tvOS 14.0 or
/// watchOS 7.0 executable; bald writes LC_DYLD_INFO_ONLY (rebase/bind
/// opcodes) until iOS/tvOS 15 and watchOS 8. In the other direction, an
/// iOS-simulator 15.x dylib or bundle gets chained fixups from bald while
/// both references write classic opcodes (ld64: "Disable for
/// simulator-related code for 2021" for dylibs/bundles below 2022Fall;
/// ld64.lld: iOS simulator from 16.0). Repro: link `POINTERS` with
/// `-arch arm64 -platform_version ios 14.0 14.0`, and with `-dylib
/// -platform_version ios-simulator 15.0 15.0`. Offending code:
/// `crates/bald-macho-core/src/lib.rs` `chained_fixups_by_default`
/// (device thresholds 15/15/8, ld64's pre-backdeploy 2021Fall set).
#[test]
fn chained_fixups_default_follows_backdeployed_device_minimums() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let mut failures = Vec::new();
    for (platform, version, triple) in [
        ("ios", "13.4", "arm64-apple-ios13.4"),
        ("tvos", "14.0", "arm64-apple-tvos14"),
        ("watchos", "7.0", "arm64-apple-watchos7"),
    ] {
        let object = assemble(&t, triple, &format!("{platform}.s"), POINTERS);
        let out = t.path(&format!("{platform}.out"));
        let result =
            bald(&["-arch", "arm64", "-platform_version", platform, version, version], &[&object, &stub], &out);
        assert_success(&result, "bald");
        if !load_commands(&out).contains("LC_DYLD_CHAINED_FIXUPS") {
            failures.push(format!("{platform} {version}: no LC_DYLD_CHAINED_FIXUPS"));
        }
    }
    let object = assemble(&t, "arm64-apple-ios15-simulator", "sim.s", POINTERS);
    let out = t.path("sim.dylib");
    let args = ["-arch", "arm64", "-dylib", "-platform_version", "ios-simulator", "15.0", "15.0"];
    assert_success(&bald(&args, &[&object, &stub], &out), "bald");
    if load_commands(&out).contains("LC_DYLD_CHAINED_FIXUPS") {
        failures.push("ios-simulator 15.0 dylib: LC_DYLD_CHAINED_FIXUPS".to_string());
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output (a `-static` link becomes a dyld-loaded image).
/// Input: any (a libSystem stub on a `-static` command line).
///
/// ld64 does not load dylibs into a static executable: `InputFiles::makeFile`
/// sets `dylibsNotAllowed` for `kStaticExecutable` and throws "ignoring
/// unexpected dylib text stub file" (or "... dylib file"), which the caller
/// turns into a warning. The output stays a static executable entered at
/// `start` (LC_UNIXTHREAD, no MH_DYLDLINK). ld64.lld does not implement
/// `-static`. bald decides the output mode from whether any dylib was loaded
/// (`OutputMode::resolve(kind, !dylibs.is_empty())`), so a dylib turns
/// `-static` into a dynamic executable that looks for `_main`: the link
/// below fails with "entry symbol `_main` not found" (with `-e start` it
/// writes LC_LOAD_DYLINKER, LC_MAIN and LC_LOAD_DYLIB). Repro: `start: b
/// start` linked with `-static` and a libSystem `.tbd`. Offending code:
/// `crates/bald-macho-prepare/src/lib.rs` (`OutputMode::resolve`) /
/// `crates/bald-macho-core/src/lib.rs` `OutputMode::resolve`.
#[test]
fn static_executable_ignores_dylib_inputs() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let object = assemble(&t, "arm64-apple-macos13", "start.s", "\t.globl start\nstart:\n\tb start\n");
    let out = t.path("static.out");
    let result =
        bald(&["-arch", "arm64", "-platform_version", "macos", "13", "13", "-static"], &[&object, &stub], &out);
    assert_success(&result, "bald -static with a dylib on the command line");
    let commands = load_commands(&out);
    assert!(
        commands.contains("LC_UNIXTHREAD")
            && !commands.contains("LC_LOAD_DYLINKER")
            && !commands.contains("LC_LOAD_DYLIB")
            && !commands.contains("DYLDLINK"),
        "-static output is a dyld-loaded image:\n{commands}"
    );
}

/// Severity: wrong-output (low; loader-visible fixup format). Input: any.
///
/// ld64's `OutputFile::chainedPointerFormat` uses DYLD_CHAINED_PTR_64_OFFSET
/// for a 64-bit userland image only when the deployment target is
/// `version2021Fall` or later (macOS 12, iOS 15, ...), and
/// DYLD_CHAINED_PTR_64 before that (arm64e likewise: ARM64E_USERLAND24 only
/// from 2021Fall or with more than 0xFFFF imports, else ARM64E); ld64.lld 23
/// always writes DYLD_CHAINED_PTR_64. For `-fixup_chains` with
/// `-platform_version macos 11.0 11.0` both references therefore write
/// pointer_format 2; bald always writes 6 (64_OFFSET), a format the macOS 11
/// userland dyld was never given by Apple's linker. Repro: link `POINTERS`
/// with `-arch arm64 -platform_version macos 11 11 -fixup_chains`.
/// Offending code: `crates/bald-macho-chained/src/lib.rs` (pointer format
/// fixed at `DYLD_CHAINED_PTR_64_OFFSET`/`ARM64E_USERLAND24`).
#[test]
fn chained_pointer_format_follows_deployment_target() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let object = assemble(&t, "arm64-apple-macos11", "pointers.s", POINTERS);
    let out = t.path("chained.out");
    let args = ["-arch", "arm64", "-platform_version", "macos", "11", "11", "-fixup_chains"];
    assert_success(&bald(&args, &[&object, &stub], &out), "bald");
    let fixups = objdump(&["--macho", "--chained-fixups"], &out);
    assert!(fixups.contains("pointer_format"), "{fixups}");
    assert!(
        fixups
            .lines()
            .filter(|line| line.contains("pointer_format"))
            .all(|line| line.contains("(DYLD_CHAINED_PTR_64)")),
        "macOS 11 chained fixups should use DYLD_CHAINED_PTR_64:\n{fixups}"
    );
}

/// Severity: accepts-invalid (an initializer that never runs). Input: any.
///
/// ld64 accepts `-init` only for a dylib: `Options::checkIllegalOptionCombinations`
/// throws "-init can only be used with -dynamiclib" for any other output
/// kind (dyld runs LC_ROUTINES only for dylibs it loads; the main
/// executable's is never called). ld64.lld ignores `-init` with a warning.
/// bald writes LC_ROUTINES_64 into an MH_EXECUTE and an MH_BUNDLE and
/// succeeds silently. Repro: `-init _ini` with an executable or `-bundle`.
/// Offending code: `crates/bald-macho-link-image/src/image.rs`
/// `init_address` (and the argument handling before it: no output-kind
/// check).
#[test]
fn init_routine_requires_a_dylib() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let object = assemble(&t, "arm64-apple-macos13", "init.s", "\t.globl _main, _ini\n_main:\n\tret\n_ini:\n\tret\n");
    let mut accepted = Vec::new();
    for kind in [None, Some("-bundle")] {
        let out = t.path("init.out");
        let mut args = vec!["-arch", "arm64", "-platform_version", "macos", "13", "13", "-init", "_ini"];
        args.extend(kind);
        if bald(&args, &[&object, &stub], &out).status.success() {
            accepted.push(format!("{kind:?}: {}", load_commands(&out).contains("LC_ROUTINES_64")));
        }
    }
    assert!(accepted.is_empty(), "-init outside -dylib was accepted (LC_ROUTINES_64 written?): {accepted:?}");
}

/// Severity: accepts-invalid (dyld-only options in an image dyld never
/// loads). Input: any.
///
/// ld64 rejects options that only dyld can act on when the output is a
/// static executable: "-rpath can only be used when creating a dynamic
/// final linked image", "-dyld_env can only used used when created main
/// executables" (only `kDynamicExecutable`), and, for `-fixup_chains`, "to
/// use chained fixups with static executables, use -fixup_chains_section".
/// ld64.lld does not implement `-static`. bald accepts all three with
/// `-static`: `-rpath` and `-fixup_chains` are silently dropped and
/// `-dyld_env` writes an LC_DYLD_ENVIRONMENT that nothing reads (its check
/// tests only `OutputKind::Executable`). Repro: `-static -e start` plus each
/// option. Offending code: `crates/bald-macho-driver-ld64/src/lib.rs`
/// `apply` (output-kind checks ignore `static_executable`).
#[test]
fn static_executable_rejects_dyld_only_options() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let object = assemble(&t, "arm64-apple-macos13", "start.s", "\t.globl start\nstart:\n\tb start\n");
    let mut accepted = Vec::new();
    for extra in [&["-rpath", "/opt/lib"][..], &["-dyld_env", "A=B"], &["-fixup_chains"]] {
        let out = t.path("static.out");
        let mut args = vec!["-arch", "arm64", "-platform_version", "macos", "13", "13", "-static"];
        args.extend_from_slice(extra);
        if bald(&args, &[&object], &out).status.success() {
            accepted.push(extra.join(" "));
        }
    }
    assert!(accepted.is_empty(), "-static accepted dyld-only options: {accepted:?}");
}

/// Severity: missing-diagnostic (low). Input: a binary dylib built for a
/// newer deployment target than the link's.
///
/// ld64.lld 23 warns "<dylib> has version 13.0.0, which is newer than target
/// minimum of 12" for a binary dylib whose LC_BUILD_VERSION `minos` exceeds
/// the `-platform_version` minimum (`checkCompatibility` runs for dylib
/// files too); ld64 warns "building for macOS-12.0, but linking with dylib
/// ... which was built for newer version 13.0". bald warns for objects
/// (A34-MACHOREL-02) but links such a dylib silently. Repro: a dylib linked
/// for macOS 13, then an executable for macOS 12 against it. Offending
/// code: dylib loading in `crates/bald-macho-driver-load/src/lib.rs` (only
/// objects reach the minimum-version warning).
#[test]
fn newer_dylib_deployment_target_warns() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let lib_object = assemble(&t, "arm64-apple-macos13", "lib.s", "\t.globl _f\n_f:\n\tret\n");
    let dylib = t.path("libnew.dylib");
    let args = [
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "13",
        "13",
        "-dylib",
        "-install_name",
        "/usr/lib/libnew.dylib",
    ];
    assert_success(&bald(&args, &[&lib_object, &stub], &dylib), "bald -dylib");
    let main = assemble(&t, "arm64-apple-macos12", "main.s", "\t.globl _main\n_main:\n\tbl _f\n\tret\n");
    let out = t.path("main.out");
    let result = bald(&["-arch", "arm64", "-platform_version", "macos", "12", "12"], &[&main, &dylib, &stub], &out);
    assert_success(&result, "bald");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("newer"), "no deployment-target warning for a newer dylib: {stderr:?}");
}

/// Severity: wrong-output (the recorded SDK version; frameworks key
/// linked-on-or-after behaviour off it). Input: clang's Darwin driver on a
/// non-Apple host (`-macos_version_min` plus `-syslibroot <SDK>`).
///
/// Without `-platform_version` or `-sdk_version`, ld64 infers the SDK
/// version from the first `-syslibroot` path: `Options::reconfigureDefaults`
/// scans back from its last digit over digits and dots, so
/// `.../MacOSX14.2.sdk` records `sdk 14.2` in LC_BUILD_VERSION (for every
/// platform but Mac Catalyst). bald records the deployment minimum (13.0)
/// as the SDK. Repro: `-arch arm64 -macos_version_min 13 -syslibroot
/// MacOSX14.2.sdk -lSystem`. Offending code:
/// `crates/bald-args-parse-macho/src/lib.rs` (the `version_min_platform`
/// arm: `sdk_version.unwrap_or(minos)`).
#[test]
fn version_min_link_infers_sdk_from_syslibroot() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let sdk = t.path("MacOSX14.2.sdk");
    std::fs::create_dir_all(sdk.join("usr/lib")).unwrap();
    std::fs::copy(system_stub(&t), sdk.join("usr/lib/libSystem.tbd")).unwrap();
    let object = assemble(&t, "arm64-apple-macos13", "main.s", "\t.globl _main\n_main:\n\tret\n");
    let out = t.path("main.out");
    let sdk_arg = sdk.to_str().unwrap();
    let args = ["-arch", "arm64", "-macos_version_min", "13.0", "-syslibroot", sdk_arg, "-lSystem"];
    assert_success(&bald(&args, &[&object], &out), "bald");
    let commands = load_commands(&out);
    let build = commands.split("cmd LC_BUILD_VERSION").nth(1).unwrap_or_default();
    let sdk_line = build.lines().find(|line| line.trim_start().starts_with("sdk ")).unwrap_or_default();
    assert!(
        sdk_line.contains("14.2"),
        "LC_BUILD_VERSION sdk should be inferred from the SDK path: {sdk_line:?}\n{commands}"
    );
}

/// Severity: wrong-output (low; extra load commands and a signature in an
/// image the kernel loads without dyld). Input: any `-static` link.
///
/// For `kStaticExecutable` ld64 writes no LC_DYSYMTAB unless the image is
/// PIE (`HeaderAndLoadCommandsAtom` constructor), no LC_BUILD_VERSION
/// unless forced (`fVersionLoadCommand` stays false), no LC_FUNCTION_STARTS
/// or LC_DATA_IN_CODE unless forced (`Options::reconfigureDefaults`), and no
/// ad-hoc code signature by default (signing is gated on
/// `dyldLoadsOutput()`). bald writes all five for an arm64 macOS
/// `-static` executable, as for a dynamic one. Repro: `start: b start`
/// linked `-static`. Offending code: `crates/bald-macho-commands/src/lib.rs`
/// (load-command set not specialised for `OutputMode::StaticExecutable`)
/// and the signing default in `crates/bald-macho-driver/src/lib.rs`.
#[test]
fn static_executable_load_commands_follow_ld64() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let object = assemble(&t, "arm64-apple-macos13", "start.s", "\t.globl start\nstart:\n\tb start\n");
    let out = t.path("static.out");
    let args = ["-arch", "arm64", "-platform_version", "macos", "13", "13", "-static"];
    assert_success(&bald(&args, &[&object], &out), "bald -static");
    let commands = load_commands(&out);
    let extra: Vec<&str> =
        ["LC_DYSYMTAB", "LC_BUILD_VERSION", "LC_FUNCTION_STARTS", "LC_DATA_IN_CODE", "LC_CODE_SIGNATURE"]
            .into_iter()
            .filter(|command| commands.contains(&format!("cmd {command}")))
            .collect();
    assert!(extra.is_empty(), "static executable has load commands ld64 omits: {extra:?}");
}

/// Severity: accepts-invalid (low). Input: a zippered link spelled with
/// ld64's version-min options.
///
/// ld64 refuses `-sdk_version` once two platforms are given ("-sdk_version
/// may not be used for zippered binaries", Options.cpp): it cannot tell
/// which platform's SDK it names. bald applies it to the macOS
/// LC_BUILD_VERSION and links. Repro: `-dylib -macos_version_min 13
/// -maccatalyst_version_min 16 -sdk_version 14`. Offending code:
/// `crates/bald-args-parse-macho/src/lib.rs` (`-sdk_version` arm).
#[test]
fn sdk_version_is_refused_for_zippered_output() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let object = assemble(&t, "arm64-apple-macos13", "f.s", "\t.globl _f\n_f:\n\tret\n");
    let out = t.path("zippered.dylib");
    let args = [
        "-arch",
        "arm64",
        "-dylib",
        "-macos_version_min",
        "13",
        "-maccatalyst_version_min",
        "16",
        "-sdk_version",
        "14",
    ];
    let result = bald(&args, &[&object], &out);
    assert!(!result.status.success(), "-sdk_version was accepted for a zippered dylib:\n{}", load_commands(&out));
}

/// Severity: wrong-output (low; an extra load command). Input: any.
///
/// ld64 writes LC_SOURCE_VERSION only when `fSourceVersionLoadCommand` is
/// set: never with `-no_source_version`, and by default only for
/// deployment targets of `version2012` (macOS 10.8, iOS 6) or later
/// (`Options::reconfigureDefaults`). ld64.lld 23 never writes it. bald
/// writes it unconditionally and lists `-no_source_version` among the
/// options it ignores, so both `-no_source_version` and an x86_64 macOS
/// 10.7 target still get LC_SOURCE_VERSION. Repro: `_main: ret` with
/// `-no_source_version`, or `-arch x86_64 -platform_version macos 10.7
/// 10.7`. Offending code: `crates/bald-args-macho/src/obsolete.rs`
/// (`-no_source_version` ignored) and the unconditional LC_SOURCE_VERSION
/// in `crates/bald-macho-commands/src/lib.rs`.
#[test]
fn source_version_command_follows_ld64_rules() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let mut present = Vec::new();
    for (arch, triple, version, extra) in [
        ("arm64", "arm64-apple-macos13", "13", Some("-no_source_version")),
        ("x86_64", "x86_64-apple-macos10.7", "10.7", None),
    ] {
        let object = assemble(&t, triple, &format!("{arch}.s"), "\t.globl _main\n_main:\n\tret\n");
        let out = t.path(&format!("{arch}.out"));
        let mut args = vec!["-arch", arch, "-platform_version", "macos", version, version];
        args.extend(extra);
        assert_success(&bald(&args, &[&object, &stub], &out), "bald");
        if load_commands(&out).contains("LC_SOURCE_VERSION") {
            present.push(format!("{arch} macOS {version} {extra:?}"));
        }
    }
    assert!(present.is_empty(), "LC_SOURCE_VERSION written where ld64 omits it: {present:?}");
}
