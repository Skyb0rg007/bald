//! Audit 34 (round 2): ld64.lld `-why_live` matching.

use bald_macho_live_state::LiveSections;
use bald_macho_why_live::report;
use std::process::Command;

/// Severity: wrong-output (ld64.lld `-why_live` omits entries).
/// Status: fixed.
/// Reference: LLD 23's Mach-O `-why_live` takes glob patterns
/// (`config->whyLive` is a `SymbolPatterns`): `-dead_strip -why_live '_l*'`
/// prints the chain of every live symbol starting with `_l`.
/// Repro: `ld64.lld -dead_strip -why_live '_l*' mo3.o -lSystem` printed
/// nothing; bald compared the pattern with each name byte for byte.
/// Offending function: `bald_macho_why_live::report` (its `definition`
/// lookup), crates/bald-macho-why-live/src/lib.rs.
#[test]
fn why_live_values_are_glob_patterns() {
    if !Command::new("clang").arg("--version").output().is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: no clang");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("w.s"),
        ".globl _leaf, _lead, _other\n.section __TEXT,__a,regular,pure_instructions\n_leaf: ret\n\
         .section __TEXT,__b,regular,pure_instructions\n_lead: ret\n\
         .section __TEXT,__c,regular,pure_instructions\n_other: ret\n",
    )
    .unwrap();
    let status = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-c", "w.s", "-o", "w.o"])
        .current_dir(temp.path())
        .status()
        .unwrap();
    assert!(status.success());
    let bytes = std::fs::read(temp.path().join("w.o")).unwrap();
    let object = bald_macho_input::parse_bytes("w.o".into(), &bytes).unwrap();
    let objects = [object];
    let rows: Vec<Vec<bool>> = objects.iter().map(|object| vec![true; object.sections.len()]).collect();
    let live = LiveSections::from_rows(&rows);
    let text = report(&objects, &live, &["_le*".to_string()]);
    assert!(text.contains("_leaf from") && text.contains("_lead from"), "{text}");
    assert!(!text.contains("_other"), "{text}");
    assert_eq!(report(&objects, &live, &["_other".to_string()]).lines().count(), 1);
}
