//! When RISC-V and LoongArch executables publish a canonical PLT address
//! for an imported function, compared with LLD 23 and the cross GNU ld.

use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{have, works};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

fn import_value(t: &AsmLinks, image: &str) -> u64 {
    let rows = readelf_stdout(&["--dyn-syms", "-W"], &t.path(image));
    let row = rows
        .lines()
        .map(|row| row.split_whitespace().collect::<Vec<_>>())
        .find(|row| row.len() == 8 && row[3..] == ["FUNC", "GLOBAL", "DEFAULT", "UND", "foo"]);
    let row = row.unwrap_or_else(|| panic!("{image} imports no foo:\n{rows}"));
    u64::from_str_radix(row[1], 16).unwrap()
}

/// Canonical addresses are required when read-only words cannot be filled
/// by the loader; GNU defaults to notext. Absolute read-only pointers
/// require a text relocation in PIE. GNU 2.44 publishes the canonical PLT
/// address for LoongArch but still relocates the read-only word: its
/// strict-text refusal is checked and publication compared under notext,
/// while LLD and bald resolve the word.
#[test]
fn canonical_plt_addresses_follow_address_uses_and_the_personality() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let reference_lld = reference_lld_path(Flavor::LdLld);
    for (arch, call, ret) in [("riscv64", "call foo", "ret"), ("loongarch64", "bl foo", "jr $ra")] {
        let target = format!("{arch}-linux-gnu");
        let gnu = format!("{arch}-linux-gnu-ld");
        let gnu = works(&gnu, &["--version"]).then(|| PathBuf::from(gnu));
        let provider =
            t.obj_for("provider", &target, &[], &format!(".text\n.globl foo\n.type foo,@function\nfoo: {ret}\n"));
        t.link_to_ok(&reference_lld, "provider.so", &["-shared", &provider], false);
        for address in [false, true] {
            let data = if address { ".section .rodata,\"a\"\n.quad foo\n" } else { "" };
            let consumer =
                t.obj_for("consumer", &target, &[], &format!(".text\n.globl _start\n_start: {call}\n{ret}\n{data}"));
            for pie in [false, true] {
                if address && pie {
                    continue;
                }
                let mode = if pie { "-pie" } else { "-no-pie" };
                for lld in [false, true] {
                    let why = format!("{arch} address={address} {mode} lld={lld}");
                    let linker = t.bald(if lld { "ld.lld" } else { "ld.bfd" });
                    t.link_to_ok(&linker, "image", &[mode, "-z", "text", &consumer, "provider.so"], false);
                    let value = import_value(&t, "image");
                    assert_eq!(value != 0, address || (!lld && !pie), "{why}");
                    if address {
                        let image = Image::read(&t.path("image"));
                        let word = image.contents(image.expect(".rodata"))[..8].try_into().unwrap();
                        assert_eq!(u64::from_le_bytes(word), value, "{why}");
                        assert!(!readelf_stdout(&["-dW"], &t.path("image")).contains("TEXTREL"), "{why}");
                    }
                    let Some(reference) = (if lld { Some(reference_lld.clone()) } else { gnu.clone() }) else {
                        eprintln!("skipping: no {arch}-linux-gnu-ld");
                        continue;
                    };
                    let mut policy = "text";
                    if !lld && arch == "loongarch64" && address {
                        let refused =
                            t.link_to(&reference, "reference", &[mode, "-z", "text", &consumer, "provider.so"], false);
                        assert!(!refused.status.success(), "{why}");
                        let stderr = String::from_utf8_lossy(&refused.stderr);
                        assert!(stderr.contains("read-only segment has dynamic relocations"), "{stderr}");
                        policy = "notext";
                    }
                    t.link_to_ok(&reference, "reference", &[mode, "-z", policy, &consumer, "provider.so"], false);
                    if policy == "notext" {
                        assert!(readelf_stdout(&["-dW"], &t.path("reference")).contains("TEXTREL"));
                        let relocations = readelf_stdout(&["-rW"], &t.path("reference"));
                        assert!(
                            relocations.lines().any(|row| row.contains("R_LARCH_64") && row.contains(" foo + ")),
                            "{relocations}"
                        );
                    }
                    assert_eq!(value != 0, import_value(&t, "reference") != 0, "{why}");
                }
            }
        }
    }
}
