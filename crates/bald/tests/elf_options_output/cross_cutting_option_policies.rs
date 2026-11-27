//! Options whose acceptance, or whose effect on a complete link, follows the
//! reference for each personality: GNU ld 2.44, LLD, and mold or gold for
//! GNU-personality spellings taken from those linkers.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::fmt::Debug;
use std::path::{Path, PathBuf};

const PROGRAM: &str = ".globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n.globl foo\nfoo: ret\n\
                       .data\n.quad 1\n.section .unused,\"ax\"\n.byte 0x90\n";

fn setup() -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["clang"], true)?;
    t.obj("a", PROGRAM);
    Some(t)
}

fn reference(mode: &str) -> PathBuf {
    if mode == "ld" { gnu_ld() } else { reference_lld_path(Flavor::LdLld) }
}

/// Link `flags <input>` with bald as `mode` and with `reference`: both
/// succeed (as `expected` says, when given) or both fail, with the same
/// `decode` of their outputs.
fn pair<T: PartialEq + Debug>(
    t: &AsmLinks,
    mode: &str,
    reference: &Path,
    flags: &[&str],
    input: &str,
    expected: Option<bool>,
    decode: impl Fn(&Path) -> T,
) {
    let results = [t.bald(mode), reference.to_owned()].into_iter().enumerate().map(|(index, linker)| {
        let output = format!("{mode}-{index}.out");
        let _ = std::fs::remove_file(t.path(&output));
        let result = t.run(&linker, &[flags, &[input, "-o", &output]].concat());
        let success = result.status.success();
        if let Some(expected) = expected {
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(success, expected, "{} {flags:?}: {stderr}", linker.display());
        }
        (success, success.then(|| decode(&t.path(&output))))
    });
    let results: Vec<_> = results.collect();
    assert_eq!(results[0], results[1], "{mode} {flags:?}");
}

#[test]
fn filters_targets_and_z_keywords_follow_each_personality() {
    let Some(t) = setup() else { return };
    for mode in ["ld", "ld.lld"] {
        let reference = reference(mode);
        let mut forms = vec!["--filter=x.so", "--auxiliary=x.so"];
        if mode == "ld" {
            forms.extend(["-Fx.so", "-fx.so"]);
        }
        for form in forms {
            pair(&t, mode, &reference, &[form], "a.o", Some(false), |_| ());
            pair(&t, mode, &reference, &["-shared", form], "a.o", Some(true), |_| ());
        }
        for flags in [["-z", "execute-only"], ["-O", "0x1"]] {
            pair(&t, mode, &reference, &flags, "a.o", None, |_| ());
        }
        for flag in [
            "--fix-cortex-a8",
            "--fix-cortex-a53-843419",
            "--cmse-implib",
            "--relax-gp",
            "--toc-optimize",
            "--pcrel-optimize",
        ] {
            pair(&t, mode, &reference, &[flag], "a.o", Some(false), |_| ());
        }
        for keyword in
            ["force-bti", "pac-plt", "bti-report=warning", "gcs=always", "gcs-report=warning", "zicfilp=unlabeled"]
        {
            pair(&t, mode, &reference, &["-z", keyword], "a.o", Some(mode == "ld"), |_| ());
        }
    }
}

#[test]
fn mold_and_gold_spellings_follow_those_linkers_or_lld() {
    if !have(&["mold", "ld.gold"]) {
        return;
    }
    let Some(t) = setup() else { return };
    for mode in ["ld", "ld.lld"] {
        for (flag, other) in [
            ("-nopie", "mold"),
            ("--nopie", "mold"),
            ("--no-threads", "ld.gold"),
            ("--demangle=gnu-v3", "ld.gold"),
            ("--plugin-opt=unknown-option", "mold"),
        ] {
            let accepted = mode == "ld" || !["-nopie", "--nopie"].contains(&flag);
            let reference = if accepted { PathBuf::from(other) } else { reference(mode) };
            pair(&t, mode, &reference, &[flag], "a.o", Some(accepted), |_| ());
        }
    }
}

#[test]
fn a_hex_call_nop_prefix_pads_the_relaxed_call_as_gnu_ld_does() {
    let Some(t) = setup() else { return };
    t.obj("cn", ".globl _start\n_start: call *foo@GOTPCREL(%rip)\nret\n.globl foo\nfoo: ret\n");
    pair(&t, "ld", &gnu_ld(), &["-z", "call-nop=prefix-0x2e"], "cn.o", Some(true), |path| {
        let image = Image::read(path);
        image.contents(image.expect(".text")).to_vec()
    });
}

#[test]
fn lld_refuses_ihex_and_reports_collected_sections() {
    let Some(t) = setup() else { return };
    let lld = reference("ld.lld");
    t.write("format.ld", "OUTPUT_FORMAT(ihex)");
    pair(&t, "ld.lld", &lld, &["-T", "format.ld"], "a.o", Some(false), |_| ());
    let report = format!("--print-gc-sections={}", t.path("gc.txt").display());
    for flag in ["--gc-sections", "--no-gc-sections"] {
        let _ = std::fs::remove_file(t.path("gc.txt"));
        pair(&t, "ld.lld", &lld, &[flag, &report], "a.o", Some(true), |_| ());
        if flag == "--gc-sections" {
            for linker in [t.bald("ld.lld"), lld.clone()] {
                t.run_ok(&linker, &[flag, &report, "a.o", "-o", "gc.out"]);
                let log = std::fs::read_to_string(t.path("gc.txt")).unwrap();
                assert!(log.contains(".unused"), "{}: {log}", linker.display());
            }
        }
    }
}
