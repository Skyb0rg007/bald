//! Unique, wrapped and weak-undefined resolution, compared with LLD 23.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const PROVIDER: &str = ".data\n.globl value, extracted\nvalue: .quad 42\nextracted: .quad 1\n";

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    Some((t, linkers))
}

#[test]
fn unique_weak_and_global_precedence_matches_lld() {
    let Some((t, linkers)) = setup() else { return };
    let object = |binding: &str, directive: &str, kind: &str, value: u32| {
        t.obj(binding, &format!(".data\n{directive} value\n{kind}value: .quad {value}\n"))
    };
    let unique = object("unique", ".globl", ".type value,@gnu_unique_object\n", 11);
    let weak = object("weak", ".weak", "", 22);
    let global = object("global", ".globl", "", 33);
    for order in [[&weak, &unique], [&unique, &weak], [&unique, &global], [&global, &unique]] {
        for multiple in [false, true] {
            let mut args = vec!["entry.o", order[0], order[1]];
            if multiple {
                args.extend(["-z", "muldefs"]);
            }
            if order.contains(&&global) && !multiple {
                for linker in &linkers {
                    t.link_fails(linker, &args, "value");
                }
            } else {
                t.agree(&linkers, &args, |t| {
                    (t.symbol("value")[4].clone(), t.symbol_value("value").wrapping_sub(t.symbol_value("datum")))
                });
            }
        }
    }
}

#[test]
fn lld_wrap_still_extracts_the_wrapped_archive_definition() {
    let Some((t, linkers)) = setup() else { return };
    let main = t.obj("main", ".data\n.quad value\n");
    let archive = t.archive("provider", &[&t.obj("provider", PROVIDER)]);
    let wrapper = t.obj("wrapper", ".data\n.globl __wrap_value\n__wrap_value: .quad 11\n");
    for linker in &linkers {
        t.link_ok(linker, &["--wrap=value", "entry.o", &main, &wrapper, &archive]);
        assert!(t.has_symbol("extracted"), "{}", linker.display());
    }
}

#[test]
fn lld_dso_reference_preserves_a_prior_weak_undefined() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let Some((t, linkers)) = setup() else { return };
    let weak = t.obj("weak", ".data\n.weak value\n.quad value\n");
    let user = t.dso(&gnu_ld(), "user", ".data\n.quad value\n");
    let archive = t.archive("provider", &[&t.obj("provider", PROVIDER)]);
    let orders = [
        ([&weak, &user, &archive], false),
        ([&user, &weak, &archive], false),
        ([&user, &archive, &weak], true),
        ([&archive, &weak, &user], true),
        ([&archive, &user, &weak], true),
    ];
    for (inputs, extracted) in orders {
        for linker in &linkers {
            t.link_ok(linker, &["--why-extract=why", "entry.o", inputs[0], inputs[1], inputs[2]]);
            let why = format!("{} {inputs:?}", linker.display());
            assert_eq!(t.has_symbol("extracted"), extracted, "{why}");
            assert_eq!(std::fs::read_to_string(t.path("why")).unwrap().contains("value"), extracted, "{why}");
        }
    }
}
