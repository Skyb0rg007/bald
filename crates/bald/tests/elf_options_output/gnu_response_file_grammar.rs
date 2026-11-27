#![cfg(unix)]
//! Input names holding separators in GNU-style response files, plain,
//! quoted or backslash-escaped: the default frontend follows GNU ld's
//! response grammar and `-flavor gnu` LLVM's POSIX one.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn separators_and_escapes_follow_each_frontends_reference_grammar() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let gnu = bald_test_support_host_tools::gnu_ld();
    let lld = reference_lld_path(Flavor::LdLld);
    for separator in [' ', '\t', '\n', '\r', '\u{b}', '\u{c}'] {
        let name = format!("input{separator}λ.o");
        std::fs::copy(t.path("entry.o"), t.path(&name)).unwrap();
        let name = t.path(&name).display().to_string();
        for form in ["plain", "quoted", "escaped"] {
            let token = match form {
                "plain" => name.clone(),
                "quoted" => format!("\"{name}\""),
                _ => name.replace(separator, &format!("\\{separator}")),
            };
            t.write("gnu.rsp", &token);
            for (reference, flavor) in [(&gnu, &[][..]), (&lld, &["-flavor", "gnu"])] {
                let expected = form != "plain" || (!flavor.is_empty() && "\u{b}\u{c}".contains(separator));
                let mut reference: PathBuf = reference.clone();
                if flavor.is_empty() && separator == '\n' && form == "escaped" {
                    let output = t.run(&gnu, &["-o", "gnu-image", "@gnu.rsp"]);
                    assert!(!output.status.success(), "GNU ld took an escaped newline");
                    // Bald keeps LLVM's escaped-newline policy in both frontends.
                    reference = lld.clone();
                }
                for (linker, lead) in [(reference, &[][..]), (t.bald("bald"), flavor)] {
                    let mut command = Command::new(&linker);
                    command.args(lead).args(["-o", "elf-image", "@gnu.rsp"]);
                    let output = command.current_dir(t.path("")).env("BALD_CACHE", "0").output().unwrap();
                    let what = format!("{separator:?} {form} {} {flavor:?}", linker.display());
                    assert_eq!(
                        output.status.success(),
                        expected,
                        "{what}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
    }
}
