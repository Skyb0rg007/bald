//! Windows PE/COFF symbol-resolution tests.

use bald_test_support_pe::pe::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// COFF encodes a tentative definition as an EXTERNAL symbol in section 0
/// whose VALUE is the block size — section 0 means "undefined" only when the
/// value is zero. The reader modelled that (`Symbol::common_size`) but the
/// writer did not, so any `-fcommon` object failed to link with "undefined
/// symbol" while lld-link accepted it. Found by difftest-pe.py.
#[test]
fn common_symbols_are_allocated_not_undefined() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    // The SAME tentative definition in two objects must collapse to one block,
    // and the larger request must win.
    let a = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "ca.c",
        "int shared_common; int other_common;\nint reader(void){ return shared_common + other_common; }\n",
        &["-fcommon"],
    );
    let b = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cb.c",
        "int shared_common;\nlong long other_common;\nint reader(void);\nint entry(void){ return reader() + shared_common; }\n",
        &["-fcommon"],
    );
    let exe = t.link_bald("common.exe", "entry", &[&a, &b]);

    // It linked at all — the regression this guards is a hard failure.
    let secs = Command::new("llvm-readobj")
        .args(["--sections"])
        .arg(&exe)
        .output()
        .unwrap();
    let secs = String::from_utf8_lossy(&secs.stdout);
    // The commons need somewhere to live: an uninitialized block big enough for
    // both (4 for shared_common, 8 for the widened other_common).
    assert!(
        secs.contains(".bss"),
        "no .bss section for the common symbols:\n{secs}"
    );
    // And they must be one block each, not one per object: .bss holds the two
    // commons plus alignment, so it cannot have grown to two copies of both.
    let vsize = secs
        .split("Name: .bss")
        .nth(1)
        .and_then(|s| s.split("VirtualSize:").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .expect("no .bss VirtualSize");
    assert!(
        (12..=32).contains(&vsize),
        ".bss is {vsize} bytes; expected one merged block per common (~12-32), \
         not a per-object copy"
    );
}

#[test]
fn duplicate_external_definitions_are_rejected_unless_allowed() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let first = t.cc("first.c", "int clash(void){return 1;}\n");
    let second = t.cc("second.c", "int clash(void){return 2;}\n");
    let entry = t.cc(
        "entry.c",
        "int clash(void); int mainCRTStartup(void){return clash();}\n",
    );

    let rejected = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("duplicate.exe"))
        .args([&entry, &first, &second])
        .output()
        .unwrap();
    assert!(
        !rejected.status.success(),
        "duplicate definitions were accepted"
    );
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(error.contains("duplicate symbol `clash`"), "{error}");

    let allowed = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--allow-multiple-definition",
            "/debug:full",
            "-e",
            "mainCRTStartup",
            "-o",
        ])
        .arg(t.path("multiple.exe"))
        .arg(format!("/pdb:{}", t.path("multiple.pdb").display()))
        .args([&entry, &first, &second])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(t.path("multiple.pdb").is_file());
}

/// A COFF weak external is an alias described by its auxiliary symbol record.
/// A strong definition wins when present; without one, relocations to the
/// public name must follow the auxiliary fallback rather than stay undefined.
#[test]
fn weak_external_uses_its_auxiliary_fallback() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let weak = t.cc(
        "weak.c",
        "__attribute__((weak)) int chosen(void){ return 41; }\n",
    );
    let main_obj = t.cc(
        "weak_main.c",
        "int chosen(void); int mainCRTStartup(void){ return chosen()+1; }\n",
    );
    let bald = t.link_bald("weak.exe", "mainCRTStartup", &[&weak, &main_obj]);
    let lld = t.path("weak_lld.exe");
    let out = Command::new("lld-link")
        .arg("/entry:mainCRTStartup")
        .arg("/subsystem:console")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .args([&weak, &main_obj])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let prefix = t.path("wineprefix-weak");
    for exe in [&bald, &lld] {
        if let Some(mut command) = pe_command(exe) {
            let run = command
                .env("WINEPREFIX", &prefix)
                .env("WINEARCH", "win64")
                .output()
                .unwrap();
            assert_eq!(
                run.status.code(),
                Some(42),
                "{} did not use the weak fallback: {}",
                exe.display(),
                String::from_utf8_lossy(&run.stderr)
            );
        }
    }
}

/// `/ALTERNATENAME:from=to` is a weak alias: it activates only when `from`
/// remains unresolved, may chain, and may lazily pull `to` from an archive.
/// A real definition and a COFF auxiliary weak alias both take precedence.
#[test]
fn alternatename_fallbacks_are_lazy_and_respect_precedence() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let fallback = t.cc(
        "alternate_fallback.c",
        r#"
unsigned long long fallback_marker = 0x13579bdf2468ace0ULL;
int fallback(void){ return 42; }
"#,
    );
    let other = t.cc(
        "alternate_other.c",
        r#"
unsigned long long other_marker = 0x8877665544332211ULL;
int other(void){ return 7; }
"#,
    );
    let unused = t.cc(
        "alternate_unused.c",
        "unsigned long long alternate_unused = 0x0f1e2d3c4b5a6978ULL;\n",
    );
    let library = t.path("alternates.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .args([&fallback, &other, &unused])
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );

    let link_pair = |name: &str, inputs: &[&Path]| -> (PathBuf, PathBuf) {
        let bald = t.link_bald(&format!("{name}.exe"), "mainCRTStartup", inputs);
        let lld = t.path(&format!("{name}_lld.exe"));
        let linked = Command::new("lld-link")
            .args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", lld.display()))
            .args(inputs)
            .output()
            .unwrap();
        assert!(
            linked.status.success(),
            "lld-link {name}: {}",
            String::from_utf8_lossy(&linked.stderr)
        );
        (bald, lld)
    };
    let run_pair = |pair: &(PathBuf, PathBuf), expected: i32| {
        let prefix = t.path("wineprefix-alternatename");
        for image in [&pair.0, &pair.1] {
            if let Some(mut command) = pe_command(image) {
                let ran = command
                    .env("WINEPREFIX", &prefix)
                    .env("WINEARCH", "win64")
                    .output()
                    .unwrap();
                assert_eq!(ran.status.code(), Some(expected), "{}", image.display());
            }
        }
    };

    let direct = t.cc(
        "alternate_direct.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=fallback")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    let direct_pair = link_pair("alternate_direct", &[&direct, &library]);
    run_pair(&direct_pair, 42);
    let fallback_marker = 0x1357_9bdf_2468_ace0u64.to_le_bytes();
    let unused_marker = 0x0f1e_2d3c_4b5a_6978u64.to_le_bytes();
    for image in [&direct_pair.0, &direct_pair.1] {
        let bytes = std::fs::read(image).unwrap();
        assert!(bytes.windows(8).any(|window| window == fallback_marker));
        assert!(!bytes.windows(8).any(|window| window == unused_marker));
    }

    let chain = t.cc(
        "alternate_chain.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=middle")
#pragma comment(linker, "/alternatename:middle=fallback")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    let chain_bald = t.link_bald("alternate_chain.exe", "mainCRTStartup", &[&chain, &library]);
    if let Some(mut command) = pe_command(&chain_bald) {
        let ran = command.output().unwrap();
        assert_eq!(ran.status.code(), Some(42), "{}", chain_bald.display());
    }
    // Some lld-link releases resolve only one /alternatename hop. Compare
    // against releases that implement chaining, but do not turn that reference
    // tool variation into a failure of bald's explicitly supported behavior.
    let chain_lld = t.path("alternate_chain_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", chain_lld.display()))
        .args([&chain, &library])
        .output()
        .unwrap();
    if linked.status.success() {
        run_pair(&(chain_bald, chain_lld), 42);
    } else {
        assert!(
            String::from_utf8_lossy(&linked.stderr).contains("undefined symbol: chosen"),
            "lld-link alternate_chain: {}",
            String::from_utf8_lossy(&linked.stderr)
        );
    }

    let strong = t.cc("alternate_strong.c", "int chosen(void){ return 19; }\n");
    let strong_pair = link_pair("alternate_strong", &[&direct, &strong, &library]);
    run_pair(&strong_pair, 19);
    for image in [&strong_pair.0, &strong_pair.1] {
        let bytes = std::fs::read(image).unwrap();
        assert!(
            !bytes.windows(8).any(|window| window == fallback_marker),
            "{} pulled the fallback despite a strong definition",
            image.display()
        );
    }

    let weak = t.cc(
        "alternate_weak.c",
        "__attribute__((weak)) int chosen(void){ return 41; }\n",
    );
    let weak_root = t.cc(
        "alternate_weak_root.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=other")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    let weak_pair = link_pair("alternate_weak", &[&weak_root, &weak, &library]);
    run_pair(&weak_pair, 41);
    let other_marker = 0x8877_6655_4433_2211u64.to_le_bytes();
    for image in [&weak_pair.0, &weak_pair.1] {
        let bytes = std::fs::read(image).unwrap();
        assert!(
            !bytes.windows(8).any(|window| window == other_marker),
            "{} let /ALTERNATENAME override the COFF weak alias",
            image.display()
        );
    }
}

/// Conflicting aliases are malformed even when their source is unused. This
/// is diagnosed while collecting directives rather than depending on a later
/// relocation to happen to expose the conflict.
#[test]
fn alias_selected_archive_member_still_reports_late_directive_conflicts() {
    if !tools() || Command::new("llvm-lib").arg("--version").output().is_err() {
        eprintln!("skipping: LLVM PE archive tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "alias_root.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=late")
#pragma comment(linker, "/alternatename:unused=first")
int chosen(void);
int mainCRTStartup(void) { return chosen(); }
"#,
    );
    let member = t.cc(
        "alias_member.c",
        r#"
#pragma comment(linker, "/alternatename:unused=second")
int late(void) { return 42; }
"#,
    );
    let library = t.path("late.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(member)
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "{}",
        String::from_utf8_lossy(&archived.stderr)
    );
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("late.exe"))
        .args([root, library])
        .output()
        .unwrap();
    assert!(!linked.status.success());
    assert!(
        String::from_utf8_lossy(&linked.stderr)
            .contains("conflicting /ALTERNATENAME for `unused`: `first` and `second`"),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
}

#[test]
fn conflicting_alternatenames_are_rejected() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "alternate_conflict_root.c",
        "int mainCRTStartup(void){ return 0; }\n",
    );
    let first = t.cc(
        "alternate_conflict_first.c",
        "#pragma comment(linker, \"/alternatename:unused_name=one\")\nint one(void){return 1;}\n",
    );
    let second = t.cc(
        "alternate_conflict_second.c",
        "#pragma comment(linker, \"/alternatename:unused_name=two\")\nint two(void){return 2;}\n",
    );
    let bald = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("alternate_conflict.exe"))
        .args([&root, &first, &second])
        .output()
        .unwrap();
    assert!(!bald.status.success());
    assert!(
        String::from_utf8_lossy(&bald.stderr).contains("conflicting /ALTERNATENAME"),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );

    let lld = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!(
            "/out:{}",
            t.path("alternate_conflict_lld.exe").display()
        ))
        .args([&root, &first, &second])
        .output()
        .unwrap();
    assert!(!lld.status.success());
}

/// `#pragma detect_mismatch` protects object-level ABI choices. Identical
/// requirements coexist, conflicting live objects fail, and an archive member
/// contributes its requirement only when normal symbol reachability pulls it.
#[test]
fn fail_if_mismatch_checks_only_live_objects() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "mismatch_root.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let same = t.cc(
        "mismatch_same.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int same_mode(void){ return 1; }
"#,
    );
    let conflict = t.cc(
        "mismatch_conflict.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "dynamic release")
int pulled_mode(void){ return 2; }
"#,
    );

    let run_link = |name: &str, inputs: &[&Path]| {
        let bald = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
            .arg(t.path(&format!("{name}.exe")))
            .args(inputs)
            .output()
            .unwrap();
        let lld = Command::new("lld-link")
            .args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!(
                "/out:{}",
                t.path(&format!("{name}_lld.exe")).display()
            ))
            .args(inputs)
            .output()
            .unwrap();
        (bald, lld)
    };

    let (bald, lld) = run_link("mismatch_same", &[&root, &same]);
    assert!(
        bald.status.success(),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(
        lld.status.success(),
        "{}",
        String::from_utf8_lossy(&lld.stderr)
    );

    let (bald, lld) = run_link("mismatch_direct", &[&root, &conflict]);
    assert!(!bald.status.success());
    let bald_error = String::from_utf8_lossy(&bald.stderr);
    assert!(
        bald_error.contains("/FAILIFMISMATCH mismatch")
            && bald_error.contains("static debug")
            && bald_error.contains("dynamic release"),
        "{bald_error}"
    );
    assert!(!lld.status.success());

    let library = t.path("mismatch.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(&conflict)
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );
    let (bald, lld) = run_link("mismatch_unpulled", &[&root, &library]);
    assert!(
        bald.status.success(),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(
        lld.status.success(),
        "{}",
        String::from_utf8_lossy(&lld.stderr)
    );

    let pulling_root = t.cc(
        "mismatch_pulling_root.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int pulled_mode(void);
int mainCRTStartup(void){ return pulled_mode(); }
"#,
    );
    let (bald, lld) = run_link("mismatch_pulled", &[&pulling_root, &library]);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let malformed = t.cc(
        "mismatch_malformed.c",
        r#"
#pragma comment(linker, "/failifmismatch:missing_equals")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let (bald, lld) = run_link("mismatch_malformed", &[&malformed]);
    assert!(!bald.status.success());
    assert!(
        String::from_utf8_lossy(&bald.stderr).contains("invalid argument"),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(!lld.status.success());
}

/// `/DEFAULTLIB:` is processed only from live objects, can introduce another
/// archive whose extracted member requests a further library, and obeys the
/// stream ordering of `/NODEFAULTLIB:` directives.
#[test]
fn default_library_directives_are_live_transitive_and_ordered() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let make_library = |name: &str, members: &[&Path]| -> PathBuf {
        let path = t.path(name);
        let output = Command::new("llvm-lib")
            .arg(format!("/out:{}", path.display()))
            .args(members)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "llvm-lib: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        path
    };
    let run_link = |name: &str, inputs: &[&Path], nostdlib: bool| {
        let mut bald = Command::new(env!("CARGO_BIN_EXE_bald"));
        bald.args(["--no-fork", "-L"])
            .arg(t.dir.path())
            .args(["-e", "mainCRTStartup", "-o"])
            .arg(t.path(&format!("{name}.exe")));
        if nostdlib {
            bald.arg("-nostdlib");
        }
        let bald = bald.args(inputs).output().unwrap();

        let mut lld = Command::new("lld-link");
        lld.args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/libpath:{}", t.dir.path().display()))
            .arg(format!(
                "/out:{}",
                t.path(&format!("{name}_lld.exe")).display()
            ));
        if nostdlib {
            lld.arg("/nodefaultlib");
        }
        let lld = lld.args(inputs).output().unwrap();
        (bald, lld)
    };

    let leaf = t.cc(
        "default_leaf.c",
        r#"
unsigned long long default_leaf_marker = 0x1029384756abcdefULL;
int default_leaf(void){ return 22; }
"#,
    );
    let leaf_library = make_library("default_leaf.lib", &[&leaf]);
    let middle = t.cc(
        "default_middle.c",
        r#"
#pragma comment(lib, "default_leaf")
int default_leaf(void);
int default_middle(void){ return default_leaf() + 20; }
"#,
    );
    let middle_library = make_library("default middle.lib", &[&middle]);
    let dormant = t.cc(
        "default_dormant.c",
        r#"
#pragma comment(lib, "library_that_does_not_exist")
unsigned long long dormant_default_marker = 0xfedcba9876543210ULL;
int dormant_default(void){ return 9; }
"#,
    );
    let dormant_library = make_library("default_dormant.lib", &[&dormant]);
    let root = t.cc(
        "default_root.c",
        r#"
#pragma comment(lib, "default middle")
int default_middle(void);
int mainCRTStartup(void){ return default_middle(); }
"#,
    );
    let (bald, lld) = run_link("default_transitive", &[&root, &dormant_library], false);
    assert!(
        bald.status.success(),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(
        lld.status.success(),
        "{}",
        String::from_utf8_lossy(&lld.stderr)
    );
    let leaf_marker = 0x1029_3847_56ab_cdefu64.to_le_bytes();
    let dormant_marker = 0xfedc_ba98_7654_3210u64.to_le_bytes();
    for image in [
        t.path("default_transitive.exe"),
        t.path("default_transitive_lld.exe"),
    ] {
        let bytes = std::fs::read(&image).unwrap();
        assert!(bytes.windows(8).any(|window| window == leaf_marker));
        assert!(!bytes.windows(8).any(|window| window == dormant_marker));
        if let Some(mut command) = pe_command(&image) {
            let ran = command
                .env("WINEPREFIX", t.path("wineprefix-defaultlib"))
                .env("WINEARCH", "win64")
                .output()
                .unwrap();
            assert_eq!(ran.status.code(), Some(42), "{}", image.display());
        }
    }

    let requested = t.cc(
        "default_requested.c",
        "int default_requested(void){ return 17; }\n",
    );
    let requested_library = make_library("default_requested.lib", &[&requested]);
    let default_first = t.cc(
        "default_first.c",
        r#"
#pragma comment(lib, "default_requested")
#pragma comment(linker, "/nodefaultlib:default_requested.lib")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let (bald, lld) = run_link("default_before_suppression", &[&default_first], false);
    assert!(
        bald.status.success(),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(
        lld.status.success(),
        "{}",
        String::from_utf8_lossy(&lld.stderr)
    );

    let suppression_first = t.cc(
        "suppression_first.c",
        r#"
#pragma comment(linker, "/nodefaultlib:default_requested.lib")
#pragma comment(lib, "default_requested")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let (bald, lld) = run_link("suppression_before_default", &[&suppression_first], false);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let only_default = t.cc(
        "only_default.c",
        r#"
#pragma comment(lib, "default_requested")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let (bald, lld) = run_link("all_defaults_suppressed", &[&only_default], true);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let missing = t.cc(
        "missing_default.c",
        r#"
#pragma comment(lib, "library_that_does_not_exist")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let (bald, lld) = run_link("missing_default", &[&missing], false);
    assert!(!bald.status.success());
    assert!(
        String::from_utf8_lossy(&bald.stderr).contains("cannot find default library"),
        "{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert!(!lld.status.success());

    // Keep these paths visibly used: their absence from the command line is
    // the feature under test, not an accidentally unused test fixture.
    assert!(leaf_library.exists());
    assert!(middle_library.exists());
    assert!(requested_library.exists());
}

/// An alternate target may come from an import library. The alias must pull
/// that short-import member and relocations to the public fallback spelling
/// must land on the imported function's thunk.
#[test]
fn alternatename_can_resolve_to_an_import() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let root = t.cc(
        "alternate_import.c",
        r#"
#pragma comment(linker, "/alternatename:ExitAlias=ExitProcess")
void ExitAlias(unsigned);
int mainCRTStartup(void){ ExitAlias(42); return 1; }
"#,
    );
    let bald = t.link_bald(
        "alternate_import.exe",
        "mainCRTStartup",
        &[root.as_path(), library.as_path()],
    );
    let lld = t.path("alternate_import_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&bald, &lld] {
        let imports = Command::new("llvm-readobj")
            .arg("--coff-imports")
            .arg(image)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&imports.stdout).contains("ExitProcess"),
            "{} omitted the alternate import",
            image.display()
        );
    }
    let prefix = t.path("wineprefix-alternate-import");
    for image in [&bald, &lld] {
        if let Some(mut command) = pe_command(image) {
            let ran = command
                .env("WINEPREFIX", &prefix)
                .env("WINEARCH", "win64")
                .output()
                .unwrap();
            assert_eq!(ran.status.code(), Some(42), "{}", image.display());
        }
    }
}

/// A corrupt archive index may point at an import member whose payload names a
/// different symbol. Restarting the `/ALTERNATENAME` outer fixpoint must not
/// append that same lying member forever; reject it cleanly instead.
#[test]
fn malformed_archive_claim_cannot_repeat_across_fixpoint_rounds() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let mut bytes = std::fs::read(&library).unwrap();
    let needle = b"ExitProcess\0kernel32.dll\0";
    let at = bytes
        .windows(needle.len())
        .rposition(|window| window == needle)
        .expect("short-import payload");
    bytes[at + b"ExitProcess".len() - 1] = b'X';
    let corrupt = t.path("corrupt-index.lib");
    std::fs::write(&corrupt, bytes).unwrap();
    let root = t.cc(
        "corrupt_index_root.c",
        r#"
__declspec(dllimport) void ExitProcess(unsigned);
int mainCRTStartup(void){ ExitProcess(0); return 1; }
"#,
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("corrupt-index.exe"))
        .args([&root, &corrupt]);
    let (linked, timed_out) = output_with_timeout(&mut command, Duration::from_secs(5));
    assert!(
        !timed_out,
        "linker repeated the malformed archive member until timeout"
    );
    assert!(!linked.status.success());
    assert!(
        String::from_utf8_lossy(&linked.stderr).contains("undefined symbol `__imp_ExitProcess`"),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
}
