#![cfg(target_os = "linux")]
//! What a link does to an existing destination (a file, a hard link, a
//! symbolic link to a file, to nothing or to itself, a directory) as its
//! output or map file, after success and after failure, against GNU ld 2.44
//! and LLD; and map files written to a FIFO or under a missing directory.

use bald_test_support_host_tools::asm_links::AsmLinks;
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::time::Duration;

const KINDS: [&str; 6] = ["regular", "hard", "link", "dangling", "cycle", "directory"];

#[derive(Debug, PartialEq)]
struct Facts {
    output: &'static str,
    target: &'static str,
    target_preserved: bool,
    alias_preserved: bool,
    success: Option<bool>,
}

/// `folder` holding `out` of `kind`, with `target` and `alias` files of
/// `previous target` where `kind` has them.
fn fixture(t: &AsmLinks, folder: &str, kind: &str) {
    let path = |name: &str| t.path(&format!("{folder}/{name}"));
    std::fs::create_dir(t.path(folder)).unwrap();
    if ["regular", "hard", "link"].contains(&kind) {
        std::fs::write(path("target"), b"previous target").unwrap();
    }
    match kind {
        "regular" => std::fs::write(path("out"), b"previous output").unwrap(),
        "hard" => {
            std::fs::hard_link(path("target"), path("out")).unwrap();
            std::fs::hard_link(path("target"), path("alias")).unwrap();
        }
        "link" | "dangling" => std::os::unix::fs::symlink("target", path("out")).unwrap(),
        "cycle" => std::os::unix::fs::symlink("out", path("out")).unwrap(),
        _ => std::fs::create_dir(path("out")).unwrap(),
    }
}

fn facts(t: &AsmLinks, folder: &str, success: Option<bool>) -> Facts {
    let path = |name: &str| t.path(&format!("{folder}/{name}"));
    let kind = |name: &str| match std::fs::symlink_metadata(path(name)) {
        Err(_) => "absent",
        Ok(meta) if meta.file_type().is_symlink() => "link",
        Ok(meta) if meta.is_dir() => "directory",
        Ok(_) => "file",
    };
    let preserved = |name: &str| !path(name).exists() || std::fs::read(path(name)).unwrap() == b"previous target";
    Facts {
        output: kind("out"),
        target: kind("target"),
        target_preserved: preserved("target"),
        alias_preserved: preserved("alias"),
        success,
    }
}

fn entry(t: &AsmLinks) -> String {
    t.obj("start", ".text\n.globl _start\n_start: xor %edi,%edi\nmov $60,%eax\nsyscall\n")
}

/// bald's transactional reports replace their pathname; reference fopen
/// writes through aliases. A successful bald link and its warm relinks
/// leave the same output.
#[test]
fn outputs_and_map_files_treat_existing_destinations_as_references_do() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = entry(&t);
    for (lld, [reference, candidate]) in t.pairs().into_iter().enumerate() {
        for map in [false, true] {
            for kind in KINDS {
                let mut outcomes = Vec::new();
                for (label, linker) in [("reference", &reference), ("candidate", &candidate)] {
                    let folder = format!("{lld}-{map}-{kind}-{label}");
                    fixture(&t, &folder, kind);
                    let out = format!("{folder}/out");
                    let image = format!("{folder}/image");
                    let flags = if map { vec!["-Map", &out, "-o", &image] } else { vec!["-o", &out] };
                    let stats: &[&str] = if label == "candidate" { &["--stats"] } else { &[] };
                    let args = [stats, &[&obj], &flags].concat();
                    let result = t.run(linker, &args);
                    outcomes.push(facts(&t, &folder, Some(result.status.success())));
                    if result.status.success() && label == "candidate" && kind != "directory" {
                        let first = std::fs::read(t.path(&out)).unwrap();
                        for _ in 0..2 {
                            let warm = t.run_cached(linker, &args, t.path(&format!("{folder}/cache")));
                            assert!(warm.status.success(), "{}", String::from_utf8_lossy(&warm.stderr));
                        }
                        assert!(std::fs::read(t.path(&out)).unwrap() == first, "{folder}: warm output differs");
                    }
                }
                let why = format!("lld {lld} map {map} {kind}: {outcomes:?}");
                if map && kind != "directory" {
                    let expected = Facts {
                        output: "file",
                        target: if ["regular", "hard", "link"].contains(&kind) { "file" } else { "absent" },
                        target_preserved: true,
                        alias_preserved: true,
                        success: Some(true),
                    };
                    assert_eq!(outcomes[1], expected, "{why}");
                } else {
                    assert_eq!(outcomes[0], outcomes[1], "{why}");
                }
            }
        }
    }
}

/// Transactional publication never creates a dangling symlink's target just
/// to remove a failed link.
#[test]
fn failed_links_clean_up_destinations_as_references_do() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj("missing", ".text\n.globl _start\n_start: call missing\n");
    for (lld, [reference, candidate]) in t.pairs().into_iter().enumerate() {
        for kind in KINDS {
            let mut outcomes = Vec::new();
            for (label, linker) in [("reference", &reference), ("candidate", &candidate)] {
                let folder = format!("failure-{lld}-{kind}-{label}");
                fixture(&t, &folder, kind);
                let result = t.run(linker, &[&obj, "-o", &format!("{folder}/out")]);
                assert!(!result.status.success(), "{folder}");
                outcomes.push(facts(&t, &folder, None));
            }
            let why = format!("lld {lld} {kind}: {outcomes:?}");
            if lld == 0 && kind == "dangling" {
                let expected = Facts {
                    output: "link",
                    target: "absent",
                    target_preserved: true,
                    alias_preserved: true,
                    success: None,
                };
                assert_eq!(outcomes[1], expected, "{why}");
            } else {
                assert_eq!(outcomes[0], outcomes[1], "{why}");
            }
        }
    }
}

/// GNU failed links remove stale main outputs; LLD's keep them.
#[test]
fn map_files_stream_to_fifos_and_a_failed_report_keeps_or_removes_the_output() {
    let Some(t) = AsmLinks::ready(&["clang", "mkfifo"], false) else { return };
    let obj = entry(&t);
    for (personality, preserved) in [("ld.bfd", false), ("ld.lld", true)] {
        let linker = t.bald(personality);
        let pipe = t.path("map.pipe");
        assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        let identity = std::fs::symlink_metadata(&pipe).unwrap().ino();
        let (sender, received) = std::sync::mpsc::channel();
        let reader = pipe.clone();
        std::thread::spawn(move || sender.send(std::fs::read(reader).unwrap()));
        let result = t.run(&linker, &[&obj, "-Map", "map.pipe", "-o", "image"]);
        assert!(result.status.success(), "{personality}: {}", String::from_utf8_lossy(&result.stderr));
        let map = received.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(String::from_utf8_lossy(&map).contains("_start"), "{personality}");
        assert_eq!(std::fs::symlink_metadata(&pipe).unwrap().ino(), identity, "{personality}");
        std::fs::remove_file(&pipe).unwrap();
        std::fs::write(t.path("preserved-image"), b"previous image").unwrap();
        let result = t.run(&linker, &[&obj, "-Map", "missing-parent/map-file", "-o", "preserved-image"]);
        assert!(!result.status.success(), "{personality}");
        let after = std::fs::read(t.path("preserved-image")).ok();
        assert_eq!(after, preserved.then(|| b"previous image".to_vec()), "{personality}");
    }
}
