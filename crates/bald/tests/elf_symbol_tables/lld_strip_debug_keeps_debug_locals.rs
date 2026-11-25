#![cfg(target_os = "linux")]
//! ld.lld 23's `--strip-debug` leaves debug sections out of the layout
//! without discarding them, so their non-section locals stay in `.symtab`
//! at SHN_ABS: an ordinary section's at its input offset, a mergeable
//! string section's at its offset within its string. A debug section of a
//! losing COMDAT group is discarded, and its locals go. GNU ld drops them all.
//! The expected values are ld.lld 23.1.4's for these inputs.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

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

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("bald-lld-strip-debug-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, entry) in [("first", "_start"), ("second", "other")] {
            std::fs::write(dir.join(format!("{name}.s")), SOURCE.replace("ENTRY", entry)).unwrap();
            let status = Command::new("as")
                .current_dir(&dir)
                .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
                .status()
                .unwrap();
            assert!(status.success());
        }
        Self(dir)
    }
    /// The (value, section index, name) of each non-section, non-file local.
    fn locals(&self, args: &[&str]) -> Vec<(u64, String, String)> {
        let out = Command::new(bald_executable())
            .current_dir(&self.0)
            .env("BALD_CACHE", "0")
            .args(args)
            .args(["-static", "-e", "_start", "first.o", "second.o", "-o", "out"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        let out = Command::new("readelf").current_dir(&self.0).args(["-sW", "out"]).output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|f| f.len() == 8 && f[4] == "LOCAL" && !matches!(f[3], "SECTION" | "FILE"))
            .map(|f| (u64::from_str_radix(f[1], 16).unwrap(), f[6].to_string(), f[7].to_string()))
            .collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn lld_strip_debug_lists_debug_section_locals_at_abs() {
    let dir = Dir::new();
    let abs = |value: u64, name: &str| (value, "ABS".to_string(), name.to_string());
    let expected = vec![
        abs(4, "named_local"),
        abs(2, "mid_local"),
        abs(4, "comdat_local"),
        abs(4, "named_local"),
        abs(2, "mid_local"),
    ];
    for extra in [&[][..], &["-X"], &["--discard-none"]] {
        let args: Vec<&str> = ["--personality=lld", "--strip-debug"].into_iter().chain(extra.iter().copied()).collect();
        assert_eq!(dir.locals(&args), expected, "{args:?}");
    }
    assert!(dir.locals(&["--personality=lld", "--strip-debug", "-x"]).is_empty());
    assert!(dir.locals(&["--personality=gnu", "--strip-debug"]).is_empty());
    // Without stripping, the locals keep their sections and output values.
    let kept = dir.locals(&["--personality=lld"]);
    assert_eq!(kept.len(), 5, "{kept:?}");
    assert!(kept.iter().all(|(_, section, _)| section != "ABS"), "{kept:?}");
}
