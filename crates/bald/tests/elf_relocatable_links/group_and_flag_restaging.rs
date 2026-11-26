//! Section groups and section flags carried through repeated `-r` links by
//! GNU ld 2.44, LLD and both bald personalities.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_GROUP};
use bald_test_support_host_tools::gnu_ld;

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    Some(AsmLinks::new())
}

fn assert_groups(image: &Image, comdat: bool) {
    let groups: Vec<_> = image.sections.iter().filter(|section| section.kind == SHT_GROUP).collect();
    assert_eq!(groups.len(), if comdat { 1 } else { 2 });
    for group in groups {
        let words: Vec<u64> = image
            .contents(group)
            .chunks(4)
            .map(|word| u64::from(u32::from_le_bytes(word.try_into().unwrap())))
            .collect();
        assert_eq!(words.len(), 3);
        assert_eq!(words[0], u64::from(comdat));
        assert!(words[1..].iter().all(|&member| 0 < member && member < image.sections.len() as u64), "{words:?}");
        let symtab = &image.sections[group.link as usize];
        assert!(u64::from(group.info) < symtab.size / symtab.entsize);
    }
}

#[test]
fn ordinary_and_comdat_groups_survive_two_partial_stages() {
    let Some(t) = setup() else { return };
    let start = t.obj("start", ".text\n.globl _start\n_start:call f0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    for comdat in [false, true] {
        let kind = if comdat { ",comdat" } else { "" };
        let objects: Vec<String> = (0..2)
            .map(|i| {
                let source = format!(
                    ".section .text.g{i},\"axG\",@progbits,sig{kind}\n.globl f{i}\nf{i}:mov $42,%eax\nret\n.section .data.g{i},\"awG\",@progbits,sig{kind}\n.long {}\n",
                    i + 1
                );
                t.obj(&format!("g{i}"), &source)
            })
            .collect();
        for linker in t.gnu_lld_and_bald() {
            t.link_to_ok(&linker, "partial1", &["-r", &objects[0], &objects[1]], false);
            assert_groups(&Image::read(&t.path("partial1")), comdat);
            t.link_to_ok(&linker, "partial2", &["-r", "partial1"], false);
            assert_groups(&Image::read(&t.path("partial2")), comdat);
            t.checked(&linker, "final", &["--gc-sections", &start, "partial2"]);
            assert_eq!(t.exit_code("final"), Some(42), "{} comdat {comdat}", linker.display());
        }
    }
}

#[test]
fn partial_links_union_section_flags_in_either_order() {
    let Some(t) = setup() else { return };
    for merge in [false, true] {
        for (first, second, wanted) in [("a", "aw", 3), ("a", "ax", 6), ("aw", "awx", 7)] {
            let objects: Vec<String> = [first, second]
                .iter()
                .enumerate()
                .map(|(i, flags)| {
                    let (flags, entsize) = if merge { (format!("{flags}M"), ",8") } else { (flags.to_string(), "") };
                    let source = format!(".section .aggregate,\"{flags}\",@progbits{entsize}\n.quad {}\n", i + 1);
                    t.obj(&format!("flags{i}"), &source)
                })
                .collect();
            for linker in t.gnu_lld_and_bald() {
                for order in [[&objects[0], &objects[1]], [&objects[1], &objects[0]]] {
                    let case = format!("{} {order:?} merge {merge}", linker.display());
                    let result = t.link_to(&linker, "partial1", &["-r", order[0], order[1]], false);
                    if merge && (first.contains('w') || second.contains('w')) && linker.ends_with("ld.lld") {
                        assert!(!result.status.success(), "{case}");
                        assert!(String::from_utf8_lossy(&result.stderr).contains("writable SHF_MERGE"), "{case}");
                        continue;
                    }
                    assert!(result.status.success(), "{case}: {}", String::from_utf8_lossy(&result.stderr));
                    t.link_to_ok(&linker, "partial2", &["-r", "partial1"], false);
                    let image = Image::read(&t.path("partial2"));
                    assert_eq!(image.expect(".aggregate").flags & 7, wanted, "{case}");
                    assert_eq!(image.expect(".aggregate").size, 16, "{case}");
                }
            }
        }
    }
}
