#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::support::assemble;
use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};
use bald_test_support_macho::tbd::Tbd;

const TARGETS: &str = "[ arm64-macos, x86_64-macos, arm64-ios, arm64-ios-simulator, arm64-tvos, arm64-watchos ]";

/// A libSystem stub exporting `_puts` for every target the tests use.
fn system_stub(t: &Md) -> PathBuf {
    Tbd::new("/usr/lib/libSystem.B.dylib", "_puts").targets(TARGETS).version("1").write(t.path("libSystem.tbd"))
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

/// Both references back-deploy chained fixups to the first device OS releases
/// whose dyld reads them: ld64's `supportsChainedFixups` is `{mac12_0,
/// iOS_13_4, tvOS_14_0, watchOS_7_0, iOS_sim_15_0, ...}` (rdar://85572905
/// "Backdeploy chained fixups to 13.4"), and ld64.lld 23's
/// `shouldEmitChainedFixups` table has iOS 13.4, tvOS 14.0, watchOS 7.0.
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

/// ld64 does not load dylibs into a static executable: `InputFiles::makeFile`
/// sets `dylibsNotAllowed` for `kStaticExecutable` and throws "ignoring
/// unexpected dylib text stub file" (or "... dylib file"), which the caller
/// turns into a warning. The output stays a static executable entered at
/// `start` (LC_UNIXTHREAD, no MH_DYLDLINK). ld64.lld does not implement
/// `-static`.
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

/// ld64's `OutputFile::chainedPointerFormat` uses DYLD_CHAINED_PTR_64_OFFSET
/// for a 64-bit userland image only when the deployment target is
/// `version2021Fall` or later (macOS 12, iOS 15, ...), and DYLD_CHAINED_PTR_64
/// before that (arm64e likewise: ARM64E_USERLAND24 only from 2021Fall or with
/// more than 0xFFFF imports, else ARM64E); ld64.lld 23 always writes
/// DYLD_CHAINED_PTR_64.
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

/// ld64 accepts `-init` only for a dylib: `Options::checkIllegalOptionCombinations`
/// throws "-init can only be used with -dynamiclib" for any other output kind (dyld
/// runs LC_ROUTINES only for dylibs it loads; the main executable's is never
/// called). ld64.lld ignores `-init` with a warning.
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

/// ld64 rejects options that only dyld can act on when the output is a static
/// executable: "-rpath can only be used when creating a dynamic final linked
/// image", "-dyld_env can only used used when created main executables" (only
/// `kDynamicExecutable`), and, for `-fixup_chains`, "to use chained fixups with
/// static executables, use -fixup_chains_section". ld64.lld does not implement
/// `-static`.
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

#[test]
fn relocatable_output_rejects_final_image_options_before_writing() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = assemble(&t, "arm64-apple-macos13", "entry.s", "\t.globl _entry\n_entry:\n\tret\n");
    let out = t.path("partial.o");
    let map = t.path("partial.map");
    let base = ["-arch", "arm64", "-platform_version", "macos", "13", "13", "-r"];
    assert_success(&bald(&base, &[&object], &out), "plain Mach-O -r");
    let previous = std::fs::read(&out).unwrap();
    for extra in [
        &["-dead_strip"][..],
        &["-rpath", "@loader_path"],
        &["-dyld_env", "A=B"],
        &["-fixup_chains"],
        &["-stack_size", "0x100000"],
        &["-pagezero_size", "0x4000"],
        &["-map", map.to_str().unwrap()],
    ] {
        let output = bald(&[&base[..], extra].concat(), &[&object], &out);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(extra[0]), "{extra:?}: {stderr}");
        assert_eq!(std::fs::read(&out).unwrap(), previous, "{extra:?}");
        assert!(!map.exists());
    }
}

/// ld64.lld 23 warns "<dylib> has version 13.0.0, which is newer than target
/// minimum of 12" for a binary dylib whose LC_BUILD_VERSION `minos` exceeds the
/// `-platform_version` minimum (`checkCompatibility` runs for dylib files too);
/// ld64 warns "building for macOS-12.0, but linking with dylib ... which was
/// built for newer version 13.0".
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

/// Without `-platform_version` or `-sdk_version`, ld64 infers the SDK version
/// from the first `-syslibroot` path: `Options::reconfigureDefaults` scans back
/// from its last digit over digits and dots, so `.../MacOSX14.2.sdk` records
/// `sdk 14.2` in LC_BUILD_VERSION (for every platform but Mac Catalyst).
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

/// For `kStaticExecutable` ld64 writes no LC_DYSYMTAB unless the image is PIE
/// (`HeaderAndLoadCommandsAtom` constructor), no LC_BUILD_VERSION unless forced
/// (`fVersionLoadCommand` stays false), no LC_FUNCTION_STARTS or
/// LC_DATA_IN_CODE unless forced (`Options::reconfigureDefaults`), and no
/// ad-hoc code signature by default (signing is gated on `dyldLoadsOutput()`).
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

/// ld64 refuses `-sdk_version` once two platforms are given ("-sdk_version may
/// not be used for zippered binaries", Options.cpp): it cannot tell which
/// platform's SDK it names.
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

/// ld64 writes LC_SOURCE_VERSION only when `fSourceVersionLoadCommand` is set:
/// never with `-no_source_version`, and by default only for deployment targets
/// of `version2012` (macOS 10.8, iOS 6) or later
/// (`Options::reconfigureDefaults`). ld64.lld 23 never writes it.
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
