#![cfg(unix)]
//! lld-link input names holding Windows command-line separators, given in
//! response files (UTF-8 with or without a BOM, UTF-16 of either order,
//! nested) and in `LINK` / `_LINK_`: bald, forking or not, accepts exactly
//! the tokens lld-link does.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

const SEPARATORS: [char; 6] = [' ', '\t', '\n', '\r', '\u{b}', '\u{c}'];

fn link(t: &AsmLinks, tokens: &[&str], variable: Option<(&str, &str)>, expected: bool) {
    let image = format!("/out:{}", t.path("image.exe").display());
    let bald = t.bald("bald");
    let runs: [(&std::path::Path, &[&str]); 3] = [
        (&reference_lld_path(Flavor::LldLink), &[]),
        (&bald, &["-flavor", "link", "--no-fork"]),
        (&bald, &["-flavor", "link"]),
    ];
    for (linker, lead) in runs {
        let mut command = Command::new(linker);
        command.current_dir(t.path("")).env("BALD_CACHE", "0").env_remove("LINK").env_remove("_LINK_");
        if let Some((name, value)) = variable {
            command.env(name, value);
        }
        command.args(lead).args(["/entry:main", "/subsystem:console", "/nodefaultlib", &image]).args(tokens);
        let output = command.output().unwrap();
        let what =
            format!("{} {tokens:?} {variable:?}:\n{}", linker.display(), String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.status.success(), expected, "{what}");
        if expected {
            assert_eq!(std::fs::read(t.path("image.exe")).unwrap()[..2], *b"MZ", "{what}");
        }
    }
}

#[test]
fn separators_in_response_files_and_link_variables_match_lld_link() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj_for("entry", "x86_64-windows-msvc", &[], ".text\n.globl main\nmain: ret\n");
    let token = |separator: char, quoted: bool| {
        let name = t.path(&format!("input{separator}λ.obj")).display().to_string();
        if quoted { format!("\"{name}\"") } else { name }
    };
    for separator in SEPARATORS {
        std::fs::copy(t.path(&obj), t.path(&format!("input{separator}λ.obj"))).unwrap();
        for quoted in [false, true] {
            let token = token(separator, quoted);
            let utf16 = |big: bool| {
                let units = std::iter::once(0xfeff).chain(token.encode_utf16());
                units.flat_map(|unit| if big { unit.to_be_bytes() } else { unit.to_le_bytes() }).collect::<Vec<u8>>()
            };
            let payloads = [
                token.as_bytes().to_vec(),
                [&b"\xef\xbb\xbf"[..], token.as_bytes()].concat(),
                utf16(false),
                utf16(true),
            ];
            for payload in payloads {
                std::fs::write(t.path("inner.rsp"), &payload).unwrap();
                t.write("outer.rsp", &format!("@\"{}\"", t.path("inner.rsp").display()));
                for nested in ["outer.rsp", "inner.rsp"] {
                    let response = format!("@{}", t.path(nested).display());
                    link(&t, &[&response], None, quoted || "\u{b}\u{c}".contains(separator));
                }
            }
        }
    }
    for variable in ["LINK", "_LINK_"] {
        for separator in SEPARATORS {
            for quoted in [false, true] {
                link(&t, &[], Some((variable, &token(separator, quoted))), quoted || "\u{b}\u{c}".contains(separator));
            }
        }
    }
}
