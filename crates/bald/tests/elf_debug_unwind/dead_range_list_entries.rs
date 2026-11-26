//! Range and location lists whose first entry names collected code, after
//! COMDAT twins, a partial link and debug-section compression, and the order
//! of `-z dead-reloc-in-nonalloc` rules, against GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

fn section(links: &AsmLinks, image: &str, name: &str) -> Vec<u8> {
    let elf = Image::read(&links.path(image));
    elf.contents(elf.expect(name)).to_vec()
}

fn pair(data: &[u8], at: usize) -> (u64, u64) {
    let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    (word(at), word(at + 8))
}

/// The entries before the terminating `0,0` pair, read as a range list or
/// (skipping each length-prefixed expression) a location list.
fn entries(data: &[u8], locations: bool) -> Vec<(u64, u64)> {
    let mut at = 0;
    let mut found = Vec::new();
    loop {
        let entry = pair(data, at);
        at += 16;
        if entry == (0, 0) {
            return found;
        }
        found.push(entry);
        if locations {
            at += 2 + usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
        }
    }
}

#[test]
fn a_dead_first_entry_never_terminates_its_list() {
    let Some(links) = AsmLinks::ready(&["objcopy"], true) else { return };
    let main = links.obj("main", ".text\n.globl _start\n_start:ret\n");
    let group = ".section .text.group,\"axG\",@progbits,group,comdat\n.globl group\ngroup:\nlocal_dead:ret\n.zero 7\n";
    for name in [".debug_ranges", ".debug_loc"] {
        let locations = name == ".debug_loc";
        let expression =
            |register: &str| if locations { format!(".short 1\n.byte {register}\n") } else { String::new() };
        for twin in [false, true] {
            let winner = links.obj("winner", group);
            let loser = links.obj(
                "loser",
                &format!(
                    "{group}.section .text.live,\"ax\"\n.globl live\nlive:ret\n.section {name},\"\",@progbits\n\
                     .quad local_dead+0,local_dead+1\n{}.quad live,live+1\n{}.quad 0,0\n.fill 256,1,0\n",
                    expression("0x50"),
                    expression("0x51"),
                ),
            );
            for (gnu, [reference, bald]) in [true, false].into_iter().zip(links.pairs()) {
                for packed in ["none", "zlib", "zlib-gnu"] {
                    let mut second = loser.clone();
                    // In the twin control, the reference to the losing local
                    // survives a first partial producer boundary.
                    if twin {
                        links.link_to_ok(&bald, "partial", &["-r", &loser], false);
                        second = "partial".into();
                    }
                    if packed != "none" {
                        links.tool(
                            "objcopy",
                            &[format!("--compress-debug-sections={packed}").as_str(), &second, "packed.o"],
                        );
                        second = "packed.o".into();
                    }
                    let mut args = vec!["--gc-sections", "-u", "live"];
                    if twin {
                        args.extend(["-u", "group"]);
                    }
                    args.extend([main.as_str(), &winner, &second]);
                    let what = (name, twin, gnu, packed);
                    links.link_to_ok(&reference, "ref", &args, false);
                    links.incremental_pair(&bald, &args, true);
                    let raw = section(&links, "out", name);
                    let found = entries(&raw, locations);
                    assert_eq!(found.len(), 2, "{what:?}: {found:?}");
                    assert_eq!(found[1].1 - found[1].0, 1, "{what:?}");
                    links.tool("objcopy", &["--decompress-debug-sections", "ref", "ref-decoded"]);
                    let decoded = section(&links, "ref-decoded", name);
                    if !gnu && packed == "zlib-gnu" {
                        // Pinned LLD applies its zero tombstone to the legacy
                        // name and retains the end addend; Bald normalizes
                        // names and emits the ordinary list tombstone.
                        assert_eq!(pair(&decoded, 0), (0, 1), "{what:?}");
                        assert_eq!(pair(&raw, 0), (1, 1), "{what:?}");
                    } else if gnu && locations && !twin {
                        // GNU's zero pair ends this list prematurely; bald
                        // keeps its nonterminating location tombstone.
                        assert_eq!(pair(&decoded, 0), (0, 0), "{what:?}");
                        assert_eq!(pair(&raw, 0), (1, 1), "{what:?}");
                    } else if gnu && twin {
                        for (image, data) in [("out", &raw), ("ref-decoded", &decoded)] {
                            let address = Image::read(&links.path(image)).symbol("group");
                            assert_eq!(pair(data, 0), (address, address + 1), "{what:?} {image}");
                        }
                    } else {
                        assert_eq!(pair(&raw, 0), pair(&decoded, 0), "{what:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn the_last_matching_dead_reloc_rule_applies_to_compressed_legacy_names() {
    let Some(links) = AsmLinks::ready(&["objcopy"], false) else { return };
    for name in [".debug_ranges", ".debug_loc"] {
        let object = links.obj(
            "rules",
            &format!(
                ".text\n.globl _start\n_start:ret\n.section .text.dead,\"ax\"\ndead:ret\n\
                 .section {name},\"\",@progbits\n.quad dead,dead+1\n.fill 256,1,0\n"
            ),
        );
        links.tool("objcopy", &["--compress-debug-sections=zlib-gnu", &object, "packed.o"]);
        for (reverse, value) in [(false, 42), (true, 7)] {
            let mut rules =
                ["dead-reloc-in-nonalloc=.debug_*=7".to_owned(), format!("dead-reloc-in-nonalloc={name}=42")];
            if reverse {
                rules.reverse();
            }
            let mut flags = vec!["--gc-sections"];
            for rule in &rules {
                flags.extend(["-z", rule]);
            }
            flags.push("packed.o");
            for bald in [links.bald("bald"), links.bald("ld.lld")] {
                links.incremental_pair(&bald, &flags, true);
                assert_eq!(
                    pair(&section(&links, "out", name), 0),
                    (value, value),
                    "{name} {rules:?} {}",
                    bald.display()
                );
            }
        }
    }
}
