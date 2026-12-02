#![cfg(target_os = "linux")]
//! ld.lld 23's `--strip-debug` leaves debug sections out of the layout
//! without discarding them, so their non-section locals stay in `.symtab`
//! at SHN_ABS: an ordinary section's at its input offset, a mergeable
//! string section's at its offset within its string. A debug section of a
//! losing COMDAT group is discarded, and its locals go. GNU ld drops them all.
//! The expected values are ld.lld 23.1.4's for these inputs.

use crate::support::Dir;

const SOURCE: &str = "\t.text
\t.globl ENTRY
ENTRY:\tret
\t.section .debug_info,\"\",@progbits
\t.long 1
named_local:
\t.long 2
\t.section .debug_str,\"MS\",@progbits,1
\t.asciz \"aaa\"
\t.ascii \"bb\"
mid_local:
\t.asciz \"b\"
\t.section .debug_line,\"G\",@progbits,grp,comdat
\t.long 7
comdat_local:
\t.long 8
\t.section .text.grp,\"axG\",@progbits,grp,comdat
\tret
";

fn locals(dir: &Dir, args: &[&str]) -> Vec<(u64, String, String)> {
    let out = dir.bald(&[args, &["-static", "-e", "_start", "first.o", "second.o", "-o", "out"]].concat());
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    dir.readelf(&["-sW", "out"])
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.len() == 8 && f[4] == "LOCAL" && !matches!(f[3], "SECTION" | "FILE"))
        .map(|f| (u64::from_str_radix(f[1], 16).unwrap(), f[6].to_string(), f[7].to_string()))
        .collect()
}

#[test]
fn lld_strip_debug_lists_debug_section_locals_at_abs() {
    let dir = Dir::new("bald-lld-strip-debug");
    for (name, entry) in [("first", "_start"), ("second", "other")] {
        dir.assemble(name, &SOURCE.replace("ENTRY", entry));
    }
    let abs = |value: u64, name: &str| (value, "ABS".to_string(), name.to_string());
    let expected = vec![
        abs(4, "named_local"),
        abs(2, "mid_local"),
        abs(4, "comdat_local"),
        abs(4, "named_local"),
        abs(2, "mid_local"),
    ];
    for extra in [&[][..], &["-X"], &["--discard-none"]] {
        let args: Vec<&str> = ["-flavor", "ld.lld", "--strip-debug"].into_iter().chain(extra.iter().copied()).collect();
        assert_eq!(locals(&dir, &args), expected, "{args:?}");
    }
    assert!(locals(&dir, &["-flavor", "ld.lld", "--strip-debug", "-x"]).is_empty());
    assert!(locals(&dir, &["-flavor", "ld.bfd", "--strip-debug"]).is_empty());
    // Without stripping, the locals keep their sections and output values.
    let kept = locals(&dir, &["-flavor", "ld.lld"]);
    assert_eq!(kept.len(), 5, "{kept:?}");
    assert!(kept.iter().all(|(_, section, _)| section != "ABS"), "{kept:?}");
}
