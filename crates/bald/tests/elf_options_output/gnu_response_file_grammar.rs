#![cfg(unix)]
//! Input names holding separators in GNU-style response files, plain,
//! quoted or backslash-escaped: the automatic and ld.bfd drivers follow GNU
//! response grammar, while the ld.lld driver follows LLVM's POSIX grammar.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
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
            for (reference, flavor, llvm) in
                [(&gnu, &[][..], false), (&gnu, &["-flavor", "ld.bfd"], false), (&lld, &["-flavor", "gnu"], true)]
            {
                let expected = match form {
                    "plain" => llvm && "\u{b}\u{c}".contains(separator),
                    "escaped" => llvm || separator != '\n',
                    _ => true,
                };
                for (linker, lead) in [(reference.clone(), &[][..]), (t.bald("bald"), flavor)] {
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
